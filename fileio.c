/*
 * debug64 - File I/O: N/L/W commands, ELF loading.
 */
#include "debug64.h"
#include <elf.h>

/* ------------------------------------------------------------------ */
/* N - Name                                                           */
/* ------------------------------------------------------------------ */

void cmd_name(const char *args)
{
    const char *p = skip_ws(args);
    if (!*p) {
        if (g.filename[0])
            printf("%s\n", g.filename);
        else
            printf("Error\n");
        return;
    }

    /* Copy filename, stripping quotes if present */
    int i = 0;
    if (*p == '"') {
        p++;
        while (*p && *p != '"' && i < PATH_MAX - 1)
            g.filename[i++] = *p++;
    } else {
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && i < PATH_MAX - 1)
            g.filename[i++] = *p++;
    }
    g.filename[i] = '\0';
}

/* ------------------------------------------------------------------ */
/* Check if file is ELF                                               */
/* ------------------------------------------------------------------ */

static int is_elf(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    unsigned char magic[4];
    int ok = (read(fd, magic, 4) == 4 &&
              magic[0] == 0x7F && magic[1] == 'E' &&
              magic[2] == 'L' && magic[3] == 'F');
    close(fd);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Check if file is executable                                        */
/* ------------------------------------------------------------------ */

static int is_executable(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return (st.st_mode & S_IXUSR) || (st.st_mode & S_IXGRP) || (st.st_mode & S_IXOTH);
}

/* ------------------------------------------------------------------ */
/* L - Load                                                           */
/* ------------------------------------------------------------------ */

void cmd_load(const char *args)
{
    if (!g.filename[0]) {
        printf("Error: no filename (use N command)\n");
        return;
    }

    const char *p = args;
    uint64_t load_addr = g.buf_base;
    p = skip_ws(p);
    if (isxdigit((unsigned char)*p))
        parse_hex(&p, &load_addr);

    /* Check if ELF executable - spawn under ptrace */
    if (is_elf(g.filename) && is_executable(g.filename)) {
        /* Kill existing child if any */
        if (g.mode == MODE_PROCESS && g.child_pid > 0)
            proc_kill();

        if (proc_spawn(g.filename) != 0)
            printf("Error: failed to spawn %s\n", g.filename);
        return;
    }

    /* Raw binary: load into buffer */
    int fd = open(g.filename, O_RDONLY);
    if (fd < 0) {
        printf("Error: cannot open %s\n", g.filename);
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        printf("Error\n");
        close(fd);
        return;
    }

    size_t size = (size_t)st.st_size;
    if (load_addr < g.buf_base ||
        load_addr + size > g.buf_base + g.buf_size) {
        printf("Error: file too large or address out of range\n");
        close(fd);
        return;
    }

    ssize_t rd = read(fd, g.buf + (load_addr - g.buf_base), size);
    close(fd);

    if (rd < 0) {
        printf("Error reading file\n");
        return;
    }

    g.write_len = (uint64_t)rd;

    /* Set synthetic RCX to file size (like BX:CX in original) */
    g.syn_regs.rcx = (uint64_t)rd;

    printf("Read %llX bytes at %016llX\n",
           (unsigned long long)rd, (unsigned long long)load_addr);

    g.cur_dump = load_addr;
    g.cur_uasm = load_addr;
}

/* ------------------------------------------------------------------ */
/* W - Write                                                          */
/* ------------------------------------------------------------------ */

void cmd_write_file(const char *args)
{
    if (!g.filename[0]) {
        printf("Error: no filename (use N command)\n");
        return;
    }

    const char *p = args;
    p = skip_ws(p);

    uint64_t start;
    uint64_t len;

    if (isxdigit((unsigned char)*p)) {
        /* W addr1 addr2  OR  W addr Lcount */
        uint64_t end;
        if (!parse_hex(&p, &start)) { printf("Error\n"); return; }
        p = skip_ws(p);
        if ((*p | 0x20) == 'l') {
            p++;
            if (!parse_hex(&p, &len)) { printf("Error\n"); return; }
        } else if (isxdigit((unsigned char)*p)) {
            if (!parse_hex(&p, &end)) { printf("Error\n"); return; }
            len = end - start + 1;
        } else {
            /* Use RCX for length */
            struct user_regs_struct *r = regs_get();
            len = r->rcx;
        }
    } else {
        /* Default: write from buffer base, length from RCX */
        struct user_regs_struct *r = regs_get();
        start = (g.mode == MODE_PROCESS) ? r->rip : g.buf_base;
        len = r->rcx;
    }

    if (len == 0) {
        printf("Error: zero length (set RCX with R command)\n");
        return;
    }

    int fd = open(g.filename, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("Error: cannot create %s\n", g.filename);
        return;
    }

    /* Read memory and write to file */
    uint8_t buf[4096];
    uint64_t remaining = len;
    uint64_t addr = start;

    while (remaining > 0) {
        size_t chunk = remaining > sizeof buf ? sizeof buf : (size_t)remaining;
        if (dbg_read(addr, buf, chunk) != 0) {
            printf("Error reading at %016llX\n", (unsigned long long)addr);
            close(fd);
            return;
        }
        ssize_t wr = write(fd, buf, chunk);
        if (wr < 0 || (size_t)wr != chunk) {
            printf("Error writing\n");
            close(fd);
            return;
        }
        addr += chunk;
        remaining -= chunk;
    }

    close(fd);
    printf("Written %llX bytes from %016llX\n",
           (unsigned long long)len, (unsigned long long)start);
}
