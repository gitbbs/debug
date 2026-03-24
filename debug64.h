/*
 * debug64 - DOS DEBUG.EXE for Linux x86-64
 * Shared types, state, and prototypes.
 */
#ifndef DEBUG64_H
#define DEBUG64_H

#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <linux/limits.h>

/* ------------------------------------------------------------------ */
/* Constants                                                          */
/* ------------------------------------------------------------------ */

#define BUF_SIZE      0x100000          /* 1 MB working buffer        */
#define BUF_BASE      0x100000ULL      /* default virtual base addr   */
#define DUMP_DEFAULT  128               /* bytes per D command         */
#define UASM_DEFAULT  32                /* bytes per U command         */
#define MAX_BP        16                /* max simultaneous breakpoints*/
#define INPUT_MAX     512               /* max input line length       */

/* ------------------------------------------------------------------ */
/* Operating mode                                                     */
/* ------------------------------------------------------------------ */

typedef enum { MODE_BUFFER, MODE_PROCESS } dbg_mode_t;

/* ------------------------------------------------------------------ */
/* Breakpoint                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t addr;
    uint8_t  orig_byte;
    int      active;
} breakpoint_t;

/* ------------------------------------------------------------------ */
/* Global debugger state                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    dbg_mode_t mode;

    /* MODE_BUFFER */
    uint8_t  *buf;
    size_t    buf_size;
    uint64_t  buf_base;

    /* MODE_PROCESS */
    pid_t     child_pid;
    int       child_stopped;   /* 1 = stopped and inspectable */
    struct user_regs_struct regs;
    int       regs_valid;
    int       regs_dirty;

    /* Synthetic registers for buffer mode */
    struct user_regs_struct syn_regs;

    /* Auto-advance cursors */
    uint64_t  cur_dump;
    uint64_t  cur_uasm;
    uint64_t  cur_asm;

    /* N command filename */
    char      filename[PATH_MAX];

    /* W command: bytes to write (set by L or R on RCX) */
    uint64_t  write_len;

    /* Breakpoints (G command) */
    breakpoint_t bp[MAX_BP];
    int          num_bp;
} dbg_state_t;

extern dbg_state_t g;   /* single global instance */

/* ------------------------------------------------------------------ */
/* Parsing helpers  (debug64.c)                                       */
/* ------------------------------------------------------------------ */

/* Skip whitespace, return pointer to next non-space */
const char *skip_ws(const char *p);

/* Parse a hex value; returns 1 on success, advances *pp past digits */
int parse_hex(const char **pp, uint64_t *out);

/* Parse a range: addr1 addr2  OR  addr1 Lcount.
   Sets *start and *end (inclusive).  Returns 1 on success. */
int parse_range(const char **pp, uint64_t *start, uint64_t *end);

/* Parse a byte list (hex bytes and 'string' / "string" literals).
   Fills buf, returns count, or -1 on error. */
int parse_byte_list(const char *p, uint8_t *buf, int max);

/* ------------------------------------------------------------------ */
/* Memory abstraction  (mem.c)                                        */
/* ------------------------------------------------------------------ */

int  mem_init(void);
void mem_fini(void);

/* Read/write through the current mode */
int  dbg_read(uint64_t addr, void *dst, size_t len);
int  dbg_write(uint64_t addr, const void *src, size_t len);

/* Commands */
void cmd_dump(const char *args);       /* D */
void cmd_enter(const char *args);      /* E */
void cmd_fill(const char *args);       /* F */
void cmd_compare(const char *args);    /* C */
void cmd_move(const char *args);       /* M */
void cmd_search(const char *args);     /* S */

/* ------------------------------------------------------------------ */
/* Registers  (regs.c)                                                */
/* ------------------------------------------------------------------ */

void regs_init(void);

/* Fetch registers from child (MODE_PROCESS) or return synthetic */
struct user_regs_struct *regs_get(void);

/* Push dirty registers to child */
void regs_flush(void);

void cmd_register(const char *args);   /* R */

/* ------------------------------------------------------------------ */
/* Disassembler  (disasm.c)                                           */
/* ------------------------------------------------------------------ */

/* Disassemble one instruction.
   code: buffer of bytes (at least 15).
   addr: virtual address (for RIP-relative display).
   out:  output string buffer (at least 128 chars).
   Returns instruction length in bytes, or 0 on error. */
int  disasm_one(const uint8_t *code, uint64_t addr,
                char *out, size_t outsz);

void cmd_unassemble(const char *args);  /* U */

/* ------------------------------------------------------------------ */
/* Assembler  (asm.c)                                                 */
/* ------------------------------------------------------------------ */

/* Assemble one instruction.
   text: assembly text (e.g. "MOV RAX,3C").
   addr: virtual address (for relative branch encoding).
   out:  output byte buffer (at least 15).
   Returns encoded length, or -1 on error. */
int  asm_one(const char *text, uint64_t addr,
             uint8_t *out, size_t outsz);

void cmd_assemble(const char *args);    /* A */

/* ------------------------------------------------------------------ */
/* Process control  (proc.c)                                          */
/* ------------------------------------------------------------------ */

int  proc_spawn(const char *path);
void proc_kill(void);
int  proc_read_mem(pid_t pid, uint64_t addr, void *buf, size_t len);
int  proc_write_mem(pid_t pid, uint64_t addr, const void *buf, size_t len);

void cmd_trace(const char *args);       /* T */
void cmd_go(const char *args);          /* G */
void cmd_proceed(const char *args);     /* P */

/* ------------------------------------------------------------------ */
/* File I/O  (fileio.c)                                               */
/* ------------------------------------------------------------------ */

void cmd_name(const char *args);        /* N */
void cmd_load(const char *args);        /* L */
void cmd_write_file(const char *args);  /* W */

#endif /* DEBUG64_H */
