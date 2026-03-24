/*
 * debug64 - Memory buffer management and D/E/F/C/M/S commands.
 */
#include "debug64.h"

/* ------------------------------------------------------------------ */
/* Buffer init / fini                                                 */
/* ------------------------------------------------------------------ */

int mem_init(void)
{
    g.buf = mmap(NULL, BUF_SIZE,
                 PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g.buf == MAP_FAILED) return 0;
    g.buf_size = BUF_SIZE;
    g.buf_base = BUF_BASE;
    g.mode     = MODE_BUFFER;
    g.cur_dump = BUF_BASE;
    g.cur_uasm = BUF_BASE;
    g.cur_asm  = BUF_BASE;
    memset(g.buf, 0, BUF_SIZE);
    return 1;
}

void mem_fini(void)
{
    if (g.buf && g.buf != MAP_FAILED)
        munmap(g.buf, g.buf_size);
    g.buf = NULL;
}

/* ------------------------------------------------------------------ */
/* Abstracted read / write                                            */
/* ------------------------------------------------------------------ */

static int buf_in_range(uint64_t addr, size_t len)
{
    return addr >= g.buf_base &&
           (addr + len) <= (g.buf_base + g.buf_size);
}

int dbg_read(uint64_t addr, void *dst, size_t len)
{
    if (g.mode == MODE_BUFFER) {
        if (!buf_in_range(addr, len)) return -1;
        memcpy(dst, g.buf + (addr - g.buf_base), len);
        return 0;
    }
    return proc_read_mem(g.child_pid, addr, dst, len);
}

int dbg_write(uint64_t addr, const void *src, size_t len)
{
    if (g.mode == MODE_BUFFER) {
        if (!buf_in_range(addr, len)) return -1;
        memcpy(g.buf + (addr - g.buf_base), src, len);
        return 0;
    }
    return proc_write_mem(g.child_pid, addr, src, len);
}

/* ------------------------------------------------------------------ */
/* D - Dump                                                           */
/* ------------------------------------------------------------------ */

void cmd_dump(const char *args)
{
    uint64_t start, end;
    const char *p = args;
    p = skip_ws(p);

    if (isxdigit((unsigned char)*p)) {
        if (!parse_hex(&p, &start)) { printf("Error\n"); return; }
        p = skip_ws(p);
        if ((*p | 0x20) == 'l') {
            p++;
            uint64_t count;
            if (!parse_hex(&p, &count)) { printf("Error\n"); return; }
            end = start + count - 1;
        } else if (isxdigit((unsigned char)*p)) {
            if (!parse_hex(&p, &end)) { printf("Error\n"); return; }
        } else {
            end = start + DUMP_DEFAULT - 1;
        }
    } else {
        start = g.cur_dump;
        end   = start + DUMP_DEFAULT - 1;
    }

    /* Align start to 16-byte boundary for nice display */
    uint64_t disp = start & ~0xFULL;

    for (uint64_t row = disp; row <= end; row += 16) {
        uint8_t line[16];
        int got = 0;
        for (int i = 0; i < 16; i++) {
            uint64_t a = row + (uint64_t)i;
            if (a >= start && a <= end) {
                uint8_t b;
                if (dbg_read(a, &b, 1) == 0) {
                    line[i] = b;
                    got = 1;
                } else {
                    line[i] = 0;
                }
            } else {
                line[i] = 0;
            }
        }
        if (!got) break;

        printf("%016llX  ", (unsigned long long)row);
        for (int i = 0; i < 16; i++) {
            uint64_t a = row + (uint64_t)i;
            if (a >= start && a <= end)
                printf("%02X", line[i]);
            else
                printf("  ");
            if (i == 7) printf("-");
            else if (i < 15) printf(" ");
        }
        printf("  ");
        for (int i = 0; i < 16; i++) {
            uint64_t a = row + (uint64_t)i;
            if (a >= start && a <= end) {
                char c = (char)line[i];
                printf("%c", (c >= 0x20 && c < 0x7F) ? c : '.');
            } else {
                printf(" ");
            }
        }
        printf("\n");
    }

    g.cur_dump = end + 1;
}

/* ------------------------------------------------------------------ */
/* E - Enter                                                          */
/* ------------------------------------------------------------------ */

void cmd_enter(const char *args)
{
    const char *p = args;
    uint64_t addr;
    if (!parse_hex(&p, &addr)) { printf("Error\n"); return; }

    p = skip_ws(p);
    if (*p) {
        /* Inline byte list */
        uint8_t bytes[256];
        int n = parse_byte_list(p, bytes, (int)sizeof bytes);
        if (n <= 0) { printf("Error\n"); return; }
        if (dbg_write(addr, bytes, (size_t)n) != 0)
            printf("Error\n");
    } else {
        /* Interactive mode */
        for (;;) {
            uint8_t cur;
            if (dbg_read(addr, &cur, 1) != 0) { printf("Error\n"); break; }
            printf("%016llX  %02X.", (unsigned long long)addr, cur);
            fflush(stdout);

            char line[INPUT_MAX];
            if (!fgets(line, sizeof line, stdin)) break;
            size_t len = strlen(line);
            if (len && line[len-1] == '\n') line[len-1] = '\0';

            const char *lp = skip_ws(line);
            if (*lp == '\0') {
                /* Space or empty: advance to next byte */
                addr++;
                continue;
            }
            if (*lp == '.') break;  /* period: done */

            uint64_t val;
            if (parse_hex(&lp, &val)) {
                uint8_t b = (uint8_t)(val & 0xFF);
                if (dbg_write(addr, &b, 1) != 0) { printf("Error\n"); break; }
            }
            addr++;
        }
    }
}

/* ------------------------------------------------------------------ */
/* F - Fill                                                           */
/* ------------------------------------------------------------------ */

void cmd_fill(const char *args)
{
    const char *p = args;
    uint64_t start, end;
    if (!parse_range(&p, &start, &end)) { printf("Error\n"); return; }

    uint8_t pattern[256];
    int plen = parse_byte_list(p, pattern, (int)sizeof pattern);
    if (plen <= 0) { printf("Error\n"); return; }

    int pi = 0;
    for (uint64_t a = start; a <= end; a++) {
        if (dbg_write(a, &pattern[pi], 1) != 0) { printf("Error\n"); return; }
        pi = (pi + 1) % plen;
    }
}

/* ------------------------------------------------------------------ */
/* C - Compare                                                        */
/* ------------------------------------------------------------------ */

void cmd_compare(const char *args)
{
    const char *p = args;
    uint64_t start, end, target;
    if (!parse_range(&p, &start, &end)) { printf("Error\n"); return; }
    if (!parse_hex(&p, &target)) { printf("Error\n"); return; }

    uint64_t len = end - start + 1;
    for (uint64_t i = 0; i < len; i++) {
        uint8_t a, b;
        if (dbg_read(start + i, &a, 1) != 0 ||
            dbg_read(target + i, &b, 1) != 0) {
            printf("Error\n");
            return;
        }
        if (a != b) {
            printf("%016llX  %02X  %02X  %016llX\n",
                   (unsigned long long)(start + i), a, b,
                   (unsigned long long)(target + i));
        }
    }
}

/* ------------------------------------------------------------------ */
/* M - Move (copy)                                                    */
/* ------------------------------------------------------------------ */

void cmd_move(const char *args)
{
    const char *p = args;
    uint64_t start, end, target;
    if (!parse_range(&p, &start, &end)) { printf("Error\n"); return; }
    if (!parse_hex(&p, &target)) { printf("Error\n"); return; }

    uint64_t len = end - start + 1;

    /* Handle overlapping: if target > start, copy backwards */
    if (target > start && target < start + len) {
        for (uint64_t i = len; i > 0; i--) {
            uint8_t b;
            if (dbg_read(start + i - 1, &b, 1) != 0 ||
                dbg_write(target + i - 1, &b, 1) != 0) {
                printf("Error\n"); return;
            }
        }
    } else {
        for (uint64_t i = 0; i < len; i++) {
            uint8_t b;
            if (dbg_read(start + i, &b, 1) != 0 ||
                dbg_write(target + i, &b, 1) != 0) {
                printf("Error\n"); return;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* S - Search                                                         */
/* ------------------------------------------------------------------ */

void cmd_search(const char *args)
{
    const char *p = args;
    uint64_t start, end;
    if (!parse_range(&p, &start, &end)) { printf("Error\n"); return; }

    uint8_t pattern[256];
    int plen = parse_byte_list(p, pattern, (int)sizeof pattern);
    if (plen <= 0) { printf("Error\n"); return; }

    for (uint64_t a = start; a + (uint64_t)plen - 1 <= end; a++) {
        int match = 1;
        for (int i = 0; i < plen && match; i++) {
            uint8_t b;
            if (dbg_read(a + (uint64_t)i, &b, 1) != 0) { printf("Error\n"); return; }
            if (b != pattern[i]) match = 0;
        }
        if (match)
            printf("%016llX\n", (unsigned long long)a);
    }
}
