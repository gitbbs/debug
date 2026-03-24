/*
 * debug64 - Register display/modify (R command).
 */
#include "debug64.h"

/* ------------------------------------------------------------------ */
/* Register name table                                                */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *name;
    size_t      offset;   /* byte offset into struct user_regs_struct */
} reg_entry_t;

#define REG(nm, field) { nm, offsetof(struct user_regs_struct, field) }

static const reg_entry_t reg_table[] = {
    REG("RAX", rax), REG("RBX", rbx), REG("RCX", rcx), REG("RDX", rdx),
    REG("RSI", rsi), REG("RDI", rdi), REG("RBP", rbp), REG("RSP", rsp),
    REG("R8",  r8),  REG("R9",  r9),  REG("R10", r10), REG("R11", r11),
    REG("R12", r12), REG("R13", r13), REG("R14", r14), REG("R15", r15),
    REG("RIP", rip),
    REG("EFL", eflags),
    REG("CS",  cs),  REG("DS",  ds),  REG("ES",  es),
    REG("FS",  fs),  REG("GS",  gs),  REG("SS",  ss),
    /* 32-bit aliases */
    REG("EAX", rax), REG("EBX", rbx), REG("ECX", rcx), REG("EDX", rdx),
    REG("ESI", rsi), REG("EDI", rdi), REG("EBP", rbp), REG("ESP", rsp),
    REG("EIP", rip),
    { NULL, 0 }
};

/* ------------------------------------------------------------------ */
/* Flags display                                                      */
/* ------------------------------------------------------------------ */

/* Classic flag pairs: set-letter / clear-letter */
static const struct { int bit; char set; char clr; } flag_bits[] = {
    { 11, 'O', '-' },  /* OF - overflow */
    { 10, 'D', '-' },  /* DF - direction */
    {  9, 'I', '-' },  /* IF - interrupt */
    {  8, 'T', '-' },  /* TF - trap */
    {  7, 'S', '-' },  /* SF - sign */
    {  6, 'Z', '-' },  /* ZF - zero */
    {  4, 'A', '-' },  /* AF - aux carry */
    {  2, 'P', '-' },  /* PF - parity */
    {  0, 'C', '-' },  /* CF - carry */
};

static void print_flags(uint64_t efl)
{
    printf("[");
    for (int i = 0; i < (int)(sizeof flag_bits / sizeof flag_bits[0]); i++) {
        if (efl & (1ULL << flag_bits[i].bit))
            printf("%c", flag_bits[i].set);
        else
            printf("%c", flag_bits[i].clr);
    }
    printf("]");
}

/* ------------------------------------------------------------------ */
/* Init synthetic registers                                           */
/* ------------------------------------------------------------------ */

void regs_init(void)
{
    memset(&g.syn_regs, 0, sizeof g.syn_regs);
    g.syn_regs.rip = BUF_BASE;
    g.syn_regs.rsp = BUF_BASE + BUF_SIZE - 8;
    g.syn_regs.eflags = 0x202;  /* IF set */
    g.syn_regs.cs  = 0x33;
    g.syn_regs.ss  = 0x2B;
}

/* ------------------------------------------------------------------ */
/* Get / flush registers                                              */
/* ------------------------------------------------------------------ */

struct user_regs_struct *regs_get(void)
{
    if (g.mode == MODE_PROCESS && g.child_stopped) {
        if (!g.regs_valid) {
            if (ptrace(PTRACE_GETREGS, g.child_pid, NULL, &g.regs) == 0)
                g.regs_valid = 1;
        }
        return &g.regs;
    }
    return &g.syn_regs;
}

void regs_flush(void)
{
    if (g.mode == MODE_PROCESS && g.regs_dirty && g.child_stopped) {
        ptrace(PTRACE_SETREGS, g.child_pid, NULL, &g.regs);
        g.regs_dirty = 0;
    }
}

/* ------------------------------------------------------------------ */
/* Display all registers + disassemble current instruction            */
/* ------------------------------------------------------------------ */

static void display_regs(void)
{
    struct user_regs_struct *r = regs_get();

    printf("RAX=%016llX RBX=%016llX RCX=%016llX RDX=%016llX\n",
           (unsigned long long)r->rax, (unsigned long long)r->rbx,
           (unsigned long long)r->rcx, (unsigned long long)r->rdx);
    printf("RSI=%016llX RDI=%016llX RBP=%016llX RSP=%016llX\n",
           (unsigned long long)r->rsi, (unsigned long long)r->rdi,
           (unsigned long long)r->rbp, (unsigned long long)r->rsp);
    printf("R8 =%016llX R9 =%016llX R10=%016llX R11=%016llX\n",
           (unsigned long long)r->r8,  (unsigned long long)r->r9,
           (unsigned long long)r->r10, (unsigned long long)r->r11);
    printf("R12=%016llX R13=%016llX R14=%016llX R15=%016llX\n",
           (unsigned long long)r->r12, (unsigned long long)r->r13,
           (unsigned long long)r->r14, (unsigned long long)r->r15);
    printf("RIP=%016llX EFL=%016llX ",
           (unsigned long long)r->rip, (unsigned long long)r->eflags);
    print_flags(r->eflags);
    printf("\n");
    printf("CS=%04llX DS=%04llX ES=%04llX FS=%04llX GS=%04llX SS=%04llX\n",
           (unsigned long long)(r->cs & 0xFFFF),
           (unsigned long long)(r->ds & 0xFFFF),
           (unsigned long long)(r->es & 0xFFFF),
           (unsigned long long)(r->fs & 0xFFFF),
           (unsigned long long)(r->gs & 0xFFFF),
           (unsigned long long)(r->ss & 0xFFFF));

    /* Disassemble instruction at RIP */
    uint8_t code[15];
    if (dbg_read(r->rip, code, sizeof code) == 0) {
        char dis[128];
        int len = disasm_one(code, r->rip, dis, sizeof dis);
        if (len > 0) {
            printf("%016llX ", (unsigned long long)r->rip);
            for (int i = 0; i < len; i++)
                printf("%02X", code[i]);
            /* Pad hex to consistent width */
            for (int i = len; i < 10; i++)
                printf("  ");
            printf(" %s\n", dis);
        }
    }
}

/* ------------------------------------------------------------------ */
/* R command                                                          */
/* ------------------------------------------------------------------ */

static const reg_entry_t *find_reg(const char *name)
{
    for (const reg_entry_t *r = reg_table; r->name; r++) {
        if (strcasecmp(name, r->name) == 0)
            return r;
    }
    return NULL;
}

void cmd_register(const char *args)
{
    const char *p = skip_ws(args);

    if (*p == '\0') {
        display_regs();
        return;
    }

    /* Extract register name */
    char name[8];
    int i = 0;
    while (*p && !isspace((unsigned char)*p) && i < 7)
        name[i++] = (char)toupper((unsigned char)*p++);
    name[i] = '\0';

    /* Handle "F" for flags register */
    const reg_entry_t *re;
    if (strcmp(name, "F") == 0)
        re = find_reg("EFL");
    else
        re = find_reg(name);

    if (!re) {
        printf("Error\n");
        return;
    }

    struct user_regs_struct *regs = regs_get();
    uint64_t *valp = (uint64_t *)((uint8_t *)regs + re->offset);

    printf("%s %016llX\n:", re->name, (unsigned long long)*valp);
    fflush(stdout);

    char line[INPUT_MAX];
    if (!fgets(line, sizeof line, stdin)) return;
    size_t len = strlen(line);
    if (len && line[len-1] == '\n') line[len-1] = '\0';

    const char *lp = skip_ws(line);
    if (*lp) {
        uint64_t val;
        if (parse_hex(&lp, &val)) {
            *valp = val;
            if (g.mode == MODE_PROCESS) g.regs_dirty = 1;
        }
    }
}
