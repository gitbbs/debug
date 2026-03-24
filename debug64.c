/*
 * debug64 - DOS DEBUG.EXE for Linux x86-64
 * Main loop, command dispatch, parsing helpers, H/Q/I/O commands.
 */
#include "debug64.h"

dbg_state_t g;   /* global debugger state */

/* ------------------------------------------------------------------ */
/* Signal handling                                                    */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t interrupted;

static void sigint_handler(int sig)
{
    (void)sig;
    interrupted = 1;
}

/* ------------------------------------------------------------------ */
/* Parsing helpers                                                    */
/* ------------------------------------------------------------------ */

const char *skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

int parse_hex(const char **pp, uint64_t *out)
{
    const char *p = skip_ws(*pp);
    if (!isxdigit((unsigned char)*p))
        return 0;
    char *end;
    *out = strtoull(p, &end, 16);
    *pp = end;
    return 1;
}

int parse_range(const char **pp, uint64_t *start, uint64_t *end)
{
    if (!parse_hex(pp, start))
        return 0;
    const char *p = skip_ws(*pp);
    if ((*p | 0x20) == 'l') {
        /* addr Lcount */
        p++;
        *pp = p;
        uint64_t count;
        if (!parse_hex(pp, &count))
            return 0;
        *end = *start + count - 1;
    } else {
        if (!parse_hex(pp, end))
            return 0;
    }
    return 1;
}

int parse_byte_list(const char *p, uint8_t *buf, int max)
{
    int n = 0;
    p = skip_ws(p);
    while (*p && n < max) {
        if (*p == '\'' || *p == '"') {
            char q = *p++;
            while (*p && *p != q && n < max)
                buf[n++] = (uint8_t)*p++;
            if (*p == q) p++;
        } else if (isxdigit((unsigned char)*p)) {
            const char *pp = p;
            uint64_t v;
            if (!parse_hex(&pp, &v)) break;
            buf[n++] = (uint8_t)(v & 0xFF);
            p = pp;
        } else {
            p++;
        }
        p = skip_ws(p);
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* H command - hex arithmetic                                         */
/* ------------------------------------------------------------------ */

static void cmd_hex(const char *args)
{
    uint64_t a, b;
    const char *p = args;
    if (!parse_hex(&p, &a) || !parse_hex(&p, &b)) {
        printf("Error\n");
        return;
    }
    printf("%04llX %04llX\n",
           (unsigned long long)((a + b) & 0xFFFF),
           (unsigned long long)((a - b) & 0xFFFF));
}

/* ------------------------------------------------------------------ */
/* I/O port stubs                                                     */
/* ------------------------------------------------------------------ */

static void cmd_input(const char *args)
{
    uint64_t port;
    const char *p = args;
    if (!parse_hex(&p, &port)) {
        printf("Error\n");
        return;
    }
    int fd = open("/dev/port", O_RDONLY);
    if (fd < 0) {
        printf("Error: cannot open /dev/port (need root)\n");
        return;
    }
    uint8_t val = 0;
    if (lseek(fd, (off_t)port, SEEK_SET) != -1)
        if (read(fd, &val, 1) == 1)
            printf("%02X\n", val);
        else
            printf("Error\n");
    else
        printf("Error\n");
    close(fd);
}

static void cmd_output(const char *args)
{
    uint64_t port, val;
    const char *p = args;
    if (!parse_hex(&p, &port) || !parse_hex(&p, &val)) {
        printf("Error\n");
        return;
    }
    int fd = open("/dev/port", O_WRONLY);
    if (fd < 0) {
        printf("Error: cannot open /dev/port (need root)\n");
        return;
    }
    uint8_t b = (uint8_t)(val & 0xFF);
    if (lseek(fd, (off_t)port, SEEK_SET) != -1)
        if (write(fd, &b, 1) != 1)
            printf("Error\n");
    close(fd);
}

/* ------------------------------------------------------------------ */
/* ? - Help                                                           */
/* ------------------------------------------------------------------ */

static void cmd_help(void)
{
    printf("A [addr]             Assemble          N filename           Name file\n");
    printf("C range addr         Compare memory    O port byte          Output to port\n");
    printf("D [addr|range]       Dump memory       P [count]            Proceed (step over)\n");
    printf("E addr [bytes]       Enter bytes       Q                    Quit\n");
    printf("F range bytes        Fill memory       R [reg]              Registers\n");
    printf("G [=addr] [bps...]   Go (run)          S range bytes        Search memory\n");
    printf("H val1 val2          Hex add/sub       T [=addr] [count]    Trace (step into)\n");
    printf("I port               Input from port   U [addr|range]       Unassemble\n");
    printf("L [addr]             Load file         W [addr] [Lcount]    Write file\n");
    printf("M range addr         Move memory       ?                    This help\n");
    printf("All values are hexadecimal. Range: addr1 addr2 or addr Lcount\n");
}

/* ------------------------------------------------------------------ */
/* Command dispatch                                                   */
/* ------------------------------------------------------------------ */

static void dispatch(const char *line)
{
    const char *p = skip_ws(line);
    if (!*p) return;

    char cmd = (char)toupper((unsigned char)*p);
    const char *args = p + 1;

    switch (cmd) {
    case 'A': cmd_assemble(args);    break;
    case 'C': cmd_compare(args);     break;
    case 'D': cmd_dump(args);        break;
    case 'E': cmd_enter(args);       break;
    case 'F': cmd_fill(args);        break;
    case 'G': cmd_go(args);          break;
    case 'H': cmd_hex(args);         break;
    case 'I': cmd_input(args);       break;
    case 'L': cmd_load(args);        break;
    case 'M': cmd_move(args);        break;
    case 'N': cmd_name(args);        break;
    case 'O': cmd_output(args);      break;
    case 'P': cmd_proceed(args);     break;
    case 'Q': break;  /* handled in main loop */
    case 'R': cmd_register(args);    break;
    case 'S': cmd_search(args);      break;
    case 'T': cmd_trace(args);       break;
    case 'U': cmd_unassemble(args);  break;
    case 'W': cmd_write_file(args);  break;
    case '?': cmd_help();           break;
    default:
        printf("Error\n");
        break;
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    /* Signal setup */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);

    /* Init buffer */
    if (!mem_init()) {
        fprintf(stderr, "Failed to allocate working buffer\n");
        return 1;
    }
    regs_init();

    /* If a filename was given on the command line, set it and load */
    if (argc > 1) {
        cmd_name(argv[1]);
        cmd_load("");
    }

    /* Main loop */
    char line[INPUT_MAX];
    for (;;) {
        interrupted = 0;
        printf("-");
        fflush(stdout);

        if (!fgets(line, sizeof line, stdin)) {
            if (interrupted) { printf("\n"); continue; }
            break;  /* EOF */
        }

        /* Strip trailing newline */
        size_t len = strlen(line);
        if (len && line[len-1] == '\n') line[len-1] = '\0';

        /* Check for Q */
        const char *p = skip_ws(line);
        if (toupper((unsigned char)*p) == 'Q' && (*skip_ws(p+1) == '\0'))
            break;

        dispatch(line);
    }

    if (g.mode == MODE_PROCESS && g.child_pid > 0)
        proc_kill();
    mem_fini();
    return 0;
}
