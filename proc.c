/*
 * debug64 - Process control via ptrace (T/G/P commands).
 */
#include "debug64.h"

/* ------------------------------------------------------------------ */
/* Low-level ptrace memory access                                     */
/* ------------------------------------------------------------------ */

int proc_read_mem(pid_t pid, uint64_t addr, void *buf, size_t len)
{
    uint8_t *dst = buf;
    size_t off = 0;

    while (off < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + off), NULL);
        if (errno != 0) return -1;

        size_t remain = len - off;
        size_t chunk = remain < sizeof(long) ? remain : sizeof(long);
        memcpy(dst + off, &word, chunk);
        off += sizeof(long);
    }
    return 0;
}

int proc_write_mem(pid_t pid, uint64_t addr, const void *buf, size_t len)
{
    const uint8_t *src = buf;
    size_t off = 0;

    while (off < len) {
        long word = 0;
        size_t remain = len - off;

        if (remain < sizeof(long)) {
            /* Read-modify-write for partial word */
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + off), NULL);
            if (errno != 0) return -1;
            memcpy(&word, src + off, remain);
        } else {
            memcpy(&word, src + off, sizeof(long));
        }

        if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + off), (void *)word) != 0)
            return -1;
        off += sizeof(long);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Spawn a process under ptrace                                       */
/* ------------------------------------------------------------------ */

int proc_spawn(const char *path)
{
    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid == 0) {
        /* Child */
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execl(path, path, (char *)NULL);
        _exit(127);
    }

    /* Parent: wait for child to stop at execve */
    int status;
    if (waitpid(pid, &status, 0) < 0) {
        kill(pid, SIGKILL);
        return -1;
    }

    if (!WIFSTOPPED(status)) {
        kill(pid, SIGKILL);
        return -1;
    }

    /* Set options for better signal handling */
    ptrace(PTRACE_SETOPTIONS, pid, NULL,
           (void *)(long)PTRACE_O_TRACEEXIT);

    g.child_pid = pid;
    g.child_stopped = 1;
    g.mode = MODE_PROCESS;
    g.regs_valid = 0;
    g.regs_dirty = 0;

    /* Get initial registers */
    struct user_regs_struct *r = regs_get();
    if (r) {
        g.cur_dump = r->rip;
        g.cur_uasm = r->rip;
        g.cur_asm  = r->rip;
        printf("Process %d stopped at entry point %016llX\n",
               pid, (unsigned long long)r->rip);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* Kill child                                                         */
/* ------------------------------------------------------------------ */

void proc_kill(void)
{
    if (g.child_pid > 0) {
        ptrace(PTRACE_KILL, g.child_pid, NULL, NULL);
        waitpid(g.child_pid, NULL, 0);
        g.child_pid = 0;
    }
    g.child_stopped = 0;
    g.mode = MODE_BUFFER;
    g.regs_valid = 0;
}

/* ------------------------------------------------------------------ */
/* Wait for child, return status info                                 */
/* ------------------------------------------------------------------ */

static int wait_child(void)
{
    int status;
    if (waitpid(g.child_pid, &status, 0) < 0) {
        printf("Error: waitpid failed\n");
        proc_kill();
        return -1;
    }

    if (WIFEXITED(status)) {
        printf("Program terminated, exit code %02X\n", WEXITSTATUS(status));
        g.child_pid = 0;
        g.child_stopped = 0;
        g.mode = MODE_BUFFER;
        return 1;  /* exited */
    }

    if (WIFSIGNALED(status)) {
        printf("Program terminated by signal %d\n", WTERMSIG(status));
        g.child_pid = 0;
        g.child_stopped = 0;
        g.mode = MODE_BUFFER;
        return 1;
    }

    if (WIFSTOPPED(status)) {
        int sig = WSTOPSIG(status);
        g.child_stopped = 1;
        g.regs_valid = 0;
        if (sig == SIGTRAP)
            return 0;  /* normal stop (single step or breakpoint) */
        printf("Program received signal %d\n", sig);
        return 0;
    }

    return -1;
}

/* ------------------------------------------------------------------ */
/* Display registers after stop (helper)                              */
/* ------------------------------------------------------------------ */

static void show_stopped(void)
{
    struct user_regs_struct *r = regs_get();
    if (!r) return;

    /* Show abbreviated register state + disassembled instruction */
    printf("RAX=%016llX RBX=%016llX RCX=%016llX RDX=%016llX\n",
           (unsigned long long)r->rax, (unsigned long long)r->rbx,
           (unsigned long long)r->rcx, (unsigned long long)r->rdx);
    printf("RSP=%016llX RBP=%016llX RSI=%016llX RDI=%016llX\n",
           (unsigned long long)r->rsp, (unsigned long long)r->rbp,
           (unsigned long long)r->rsi, (unsigned long long)r->rdi);
    printf("RIP=%016llX EFL=%016llX\n",
           (unsigned long long)r->rip, (unsigned long long)r->eflags);

    uint8_t code[15];
    if (dbg_read(r->rip, code, sizeof code) == 0) {
        char dis[256];
        int len = disasm_one(code, r->rip, dis, sizeof dis);
        if (len > 0) {
            printf("%016llX ", (unsigned long long)r->rip);
            for (int i = 0; i < len; i++)
                printf("%02X", code[i]);
            for (int i = len; i < 10; i++)
                printf("  ");
            printf(" %s\n", dis);
        }
    }

    g.cur_uasm = r->rip;
}

/* ------------------------------------------------------------------ */
/* T - Trace (single step)                                            */
/* ------------------------------------------------------------------ */

void cmd_trace(const char *args)
{
    if (g.mode != MODE_PROCESS || !g.child_stopped) {
        printf("No process\n");
        return;
    }

    const char *p = args;
    p = skip_ws(p);

    /* T [=addr] [count] */
    if (*p == '=') {
        p++;
        uint64_t addr;
        if (parse_hex(&p, &addr)) {
            struct user_regs_struct *r = regs_get();
            r->rip = addr;
            g.regs_dirty = 1;
        }
    }

    uint64_t count = 1;
    parse_hex(&p, &count);
    if (count == 0) count = 1;

    regs_flush();

    for (uint64_t i = 0; i < count; i++) {
        if (ptrace(PTRACE_SINGLESTEP, g.child_pid, NULL, NULL) != 0) {
            printf("Error: ptrace singlestep\n");
            return;
        }
        int rc = wait_child();
        if (rc != 0) return;  /* exited or error */

        show_stopped();
    }
}

/* ------------------------------------------------------------------ */
/* G - Go (with optional breakpoints)                                 */
/* ------------------------------------------------------------------ */

void cmd_go(const char *args)
{
    if (g.mode != MODE_PROCESS || !g.child_stopped) {
        printf("No process\n");
        return;
    }

    const char *p = args;
    p = skip_ws(p);

    /* G [=addr] [bp1 bp2 ...] */
    if (*p == '=') {
        p++;
        uint64_t addr;
        if (parse_hex(&p, &addr)) {
            struct user_regs_struct *r = regs_get();
            r->rip = addr;
            g.regs_dirty = 1;
        }
    }

    /* Parse breakpoint addresses */
    g.num_bp = 0;
    while (g.num_bp < MAX_BP) {
        uint64_t bpaddr;
        if (!parse_hex(&p, &bpaddr)) break;
        g.bp[g.num_bp].addr = bpaddr;
        g.bp[g.num_bp].active = 0;
        g.num_bp++;
    }

    /* Set breakpoints (save original bytes, write INT3) */
    for (int i = 0; i < g.num_bp; i++) {
        uint8_t orig;
        if (dbg_read(g.bp[i].addr, &orig, 1) != 0) {
            printf("Error setting breakpoint at %016llX\n",
                   (unsigned long long)g.bp[i].addr);
            continue;
        }
        g.bp[i].orig_byte = orig;
        uint8_t int3 = 0xCC;
        if (dbg_write(g.bp[i].addr, &int3, 1) == 0)
            g.bp[i].active = 1;
    }

    regs_flush();

    /* Continue execution */
    if (ptrace(PTRACE_CONT, g.child_pid, NULL, NULL) != 0) {
        printf("Error: ptrace continue\n");
        goto cleanup;
    }

    int rc = wait_child();

    /* Check if we hit a breakpoint */
    if (rc == 0 && g.child_stopped) {
        struct user_regs_struct *r = regs_get();
        uint64_t stop_ip = r->rip - 1;  /* INT3 advances RIP by 1 */

        for (int i = 0; i < g.num_bp; i++) {
            if (g.bp[i].active && g.bp[i].addr == stop_ip) {
                /* Restore original byte and back up RIP */
                r->rip = stop_ip;
                g.regs_dirty = 1;
                regs_flush();
                g.regs_valid = 0;  /* re-fetch after update */
                break;
            }
        }

        show_stopped();
    }

cleanup:
    /* Restore all breakpoint bytes */
    for (int i = 0; i < g.num_bp; i++) {
        if (g.bp[i].active)
            dbg_write(g.bp[i].addr, &g.bp[i].orig_byte, 1);
    }
    g.num_bp = 0;
}

/* ------------------------------------------------------------------ */
/* P - Proceed (step over CALL, REP, LOOP)                            */
/* ------------------------------------------------------------------ */

void cmd_proceed(const char *args)
{
    if (g.mode != MODE_PROCESS || !g.child_stopped) {
        printf("No process\n");
        return;
    }

    const char *p = args;
    uint64_t count = 1;
    p = skip_ws(p);
    parse_hex(&p, &count);
    if (count == 0) count = 1;

    for (uint64_t i = 0; i < count; i++) {
        struct user_regs_struct *r = regs_get();
        uint64_t rip = r->rip;

        /* Read current instruction to decide step-over behavior */
        uint8_t code[15];
        if (dbg_read(rip, code, sizeof code) != 0) {
            printf("Error reading at RIP\n");
            return;
        }

        char dis[256];
        int ilen = disasm_one(code, rip, dis, sizeof dis);
        if (ilen <= 0) ilen = 1;

        /* Check if instruction is CALL, REP*, or LOOP* */
        int step_over = 0;
        int off = 0;

        /* Skip REX prefix */
        if (code[off] >= 0x40 && code[off] <= 0x4F) off++;

        uint8_t b = code[off];
        if (b == 0xE8) step_over = 1;              /* CALL rel32 */
        else if (b == 0xFF) {
            int reg = (code[off+1] >> 3) & 7;
            if (reg == 2 || reg == 3) step_over = 1; /* CALL r/m */
        }
        else if (b == 0xF2 || b == 0xF3) step_over = 1; /* REP/REPNE */
        else if (b == 0x9A) step_over = 1;          /* CALL FAR */
        else if (b == 0xE0 || b == 0xE1 || b == 0xE2) step_over = 1; /* LOOP* */
        else if (b == 0xCD) step_over = 1;          /* INT n */

        if (step_over) {
            /* Set temp breakpoint at next instruction */
            uint64_t next_ip = rip + (uint64_t)ilen;
            uint8_t orig;
            if (dbg_read(next_ip, &orig, 1) != 0) {
                printf("Error\n"); return;
            }
            uint8_t int3 = 0xCC;
            dbg_write(next_ip, &int3, 1);

            regs_flush();
            ptrace(PTRACE_CONT, g.child_pid, NULL, NULL);
            int rc = wait_child();

            /* Restore original byte */
            dbg_write(next_ip, &orig, 1);

            if (rc != 0) return;

            /* Adjust RIP if we hit our breakpoint */
            r = regs_get();
            if (r->rip - 1 == next_ip) {
                r->rip = next_ip;
                g.regs_dirty = 1;
                regs_flush();
                g.regs_valid = 0;
            }
        } else {
            /* Normal single step */
            regs_flush();
            if (ptrace(PTRACE_SINGLESTEP, g.child_pid, NULL, NULL) != 0) {
                printf("Error\n"); return;
            }
            if (wait_child() != 0) return;
        }

        show_stopped();
    }
}
