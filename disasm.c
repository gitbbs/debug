/*
 * debug64 - Table-driven x86-64 disassembler.
 * Covers the most common instructions; unknown opcodes → DB xx.
 */
#include "debug64.h"

/* ------------------------------------------------------------------ */
/* Operand type codes                                                 */
/* ------------------------------------------------------------------ */

enum {
    OP_NONE = 0,
    OP_RM8,  OP_RM16, OP_RM32, OP_RM64,   /* ModR/M r/m field */
    OP_R8,   OP_R16,  OP_R32,  OP_R64,     /* ModR/M reg field */
    OP_IMM8, OP_IMM16, OP_IMM32, OP_IMM64, /* immediate */
    OP_REL8, OP_REL32,                      /* relative offset */
    OP_AL,   OP_AX,  OP_EAX, OP_RAX,       /* implicit accumulators */
    OP_CL,                                  /* implicit CL */
    OP_1,                                   /* implicit 1 */
    OP_MOFFS8, OP_MOFFS64,                  /* absolute mem offset */
    OP_SREG,                                /* segment register */
    OP_RM_ONLY,                             /* r/m field, no reg (e.g. group) */
};

/* Flags */
#define F_MODRM   0x01   /* has ModR/M byte */
#define F_GROUP   0x02   /* uses group table (reg field selects) */
#define F_DBIT    0x04   /* direction: reg is dst when d=1 */
#define F_WBIT    0x08   /* width: 8-bit when w=0, default when w=1 */
#define F_PREFIX_66 0x10 /* affected by 66 prefix */
#define F_NO_REX_W 0x20  /* do NOT show 64-bit operands even with REX.W */

/* ------------------------------------------------------------------ */
/* Opcode table entry                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *mnemonic;
    uint8_t op1, op2;
    uint8_t flags;
    uint8_t group_idx;  /* which group table, if F_GROUP */
} opcode_t;

/* ------------------------------------------------------------------ */
/* Group tables (indexed by ModR/M /reg)                              */
/* ------------------------------------------------------------------ */

/* Group 1: ADD OR ADC SBB AND SUB XOR CMP */
static const char *grp1_names[] = {
    "ADD", "OR", "ADC", "SBB", "AND", "SUB", "XOR", "CMP"
};

/* Group 2: ROL ROR RCL RCR SHL SHR SAL SAR */
static const char *grp2_names[] = {
    "ROL", "ROR", "RCL", "RCR", "SHL", "SHR", "SAL", "SAR"
};

/* Group 3: TEST ??? NOT NEG MUL IMUL DIV IDIV */
static const char *grp3_names[] = {
    "TEST", NULL, "NOT", "NEG", "MUL", "IMUL", "DIV", "IDIV"
};

/* Group 4: INC DEC */
static const char *grp4_names[] = {
    "INC", "DEC", NULL, NULL, NULL, NULL, NULL, NULL
};

/* Group 5: INC DEC CALL CALLF JMP JMPF PUSH */
static const char *grp5_names[] = {
    "INC", "DEC", "CALL", "CALL FAR", "JMP", "JMP FAR", "PUSH", NULL
};

/* Group 11: MOV */
/* grp11_names removed - MOV is handled directly in C6/C7 decode */

/* ------------------------------------------------------------------ */
/* Condition codes                                                    */
/* ------------------------------------------------------------------ */

static const char *cc_names[16] = {
    "O","NO","B","NB","Z","NZ","BE","A",
    "S","NS","PE","PO","L","GE","LE","G"
};

/* ------------------------------------------------------------------ */
/* Register names                                                     */
/* ------------------------------------------------------------------ */

static const char *reg64[16] = {
    "RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
    "R8","R9","R10","R11","R12","R13","R14","R15"
};
static const char *reg32[16] = {
    "EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI",
    "R8D","R9D","R10D","R11D","R12D","R13D","R14D","R15D"
};
static const char *reg16[16] = {
    "AX","CX","DX","BX","SP","BP","SI","DI",
    "R8W","R9W","R10W","R11W","R12W","R13W","R14W","R15W"
};
static const char *reg8[16] = {
    "AL","CL","DL","BL","AH","CH","DH","BH",
    "R8B","R9B","R10B","R11B","R12B","R13B","R14B","R15B"
};
static const char *reg8_rex[16] = {
    "AL","CL","DL","BL","SPL","BPL","SIL","DIL",
    "R8B","R9B","R10B","R11B","R12B","R13B","R14B","R15B"
};
/* sreg_names - used if segment register operands are needed */
/* static const char *sreg_names[] = {"ES","CS","SS","DS","FS","GS","?","?"}; */

static const char *xmm_names[16] = {
    "XMM0","XMM1","XMM2","XMM3","XMM4","XMM5","XMM6","XMM7",
    "XMM8","XMM9","XMM10","XMM11","XMM12","XMM13","XMM14","XMM15"
};

/* ------------------------------------------------------------------ */
/* Decoder state                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    const uint8_t *code;
    int pos;             /* current byte position */
    int max;             /* max bytes available */
    uint64_t addr;       /* virtual address of code[0] */

    /* Prefixes */
    int has_rex;
    int rex_w, rex_r, rex_x, rex_b;
    int pfx_66, pfx_67, pfx_f2, pfx_f3;
    int seg_override;    /* -1 or 0-5 */

    /* Decoded */
    int modrm;
    int modrm_mod, modrm_reg, modrm_rm;
    int sib;
    int sib_scale, sib_index, sib_base;
    int64_t disp;
    int disp_size;

    /* Output */
    char out[256];
    int  out_pos;
} dstate_t;

static uint8_t fetch(dstate_t *d)
{
    if (d->pos >= d->max) return 0;
    return d->code[d->pos++];
}

static uint8_t peek(dstate_t *d)
{
    if (d->pos >= d->max) return 0;
    return d->code[d->pos];
}

static int32_t fetch_imm8(dstate_t *d)  { return (int8_t)fetch(d); }
static int32_t fetch_imm16(dstate_t *d) { uint16_t v = fetch(d); v |= (uint16_t)fetch(d)<<8; return (int16_t)v; }
static int32_t fetch_imm32(dstate_t *d) { uint32_t v = fetch(d); v |= (uint32_t)fetch(d)<<8;
                                           v |= (uint32_t)fetch(d)<<16; v |= (uint32_t)fetch(d)<<24;
                                           return (int32_t)v; }
static int64_t fetch_imm64(dstate_t *d) { int64_t lo = (uint32_t)fetch_imm32(d);
                                           int64_t hi = (uint32_t)fetch_imm32(d);
                                           return lo | (hi << 32); }

/* ------------------------------------------------------------------ */
/* Decode ModR/M + SIB + Displacement                                 */
/* ------------------------------------------------------------------ */

static void decode_modrm(dstate_t *d)
{
    d->modrm = fetch(d);
    d->modrm_mod = (d->modrm >> 6) & 3;
    d->modrm_reg = ((d->modrm >> 3) & 7) | (d->rex_r << 3);
    d->modrm_rm  = (d->modrm & 7) | (d->rex_b << 3);

    d->disp = 0;
    d->disp_size = 0;

    if (d->modrm_mod == 3) return;  /* register direct */

    int rm_low = d->modrm & 7;  /* without REX.B */

    if (rm_low == 4) {
        /* SIB follows */
        d->sib = fetch(d);
        d->sib_scale = (d->sib >> 6) & 3;
        d->sib_index = ((d->sib >> 3) & 7) | (d->rex_x << 3);
        d->sib_base  = (d->sib & 7) | (d->rex_b << 3);

        /* Update modrm_rm to reflect actual base from SIB */
        if (d->modrm_mod == 0 && (d->sib & 7) == 5) {
            d->disp = fetch_imm32(d);
            d->disp_size = 4;
            return;
        }
    }

    if (d->modrm_mod == 0 && rm_low == 5) {
        /* RIP-relative */
        d->disp = fetch_imm32(d);
        d->disp_size = 4;
    } else if (d->modrm_mod == 1) {
        d->disp = fetch_imm8(d);
        d->disp_size = 1;
    } else if (d->modrm_mod == 2) {
        d->disp = fetch_imm32(d);
        d->disp_size = 4;
    }
}

/* ------------------------------------------------------------------ */
/* Format a register name by size                                     */
/* ------------------------------------------------------------------ */

static const char *regname(int idx, int bits, int has_rex)
{
    idx &= 15;
    switch (bits) {
    case 64: return reg64[idx];
    case 32: return reg32[idx];
    case 16: return reg16[idx];
    case 8:  return has_rex ? reg8_rex[idx] : reg8[idx];
    default: return "???";
    }
}

/* ------------------------------------------------------------------ */
/* Format a memory operand                                            */
/* ------------------------------------------------------------------ */

static void fmt_mem(dstate_t *d, char *buf, size_t sz, int bits)
{
    const char *szpfx = "";
    if (bits == 8)  szpfx = "BYTE PTR ";
    else if (bits == 16) szpfx = "WORD PTR ";
    else if (bits == 32) szpfx = "DWORD PTR ";
    else if (bits == 64) szpfx = "QWORD PTR ";

    int rm_low = d->modrm & 7;

    if (d->modrm_mod == 0 && rm_low == 5) {
        /* RIP-relative */
        uint64_t target = d->addr + (uint64_t)d->pos + (uint64_t)d->disp;
        snprintf(buf, sz, "%s[%016llX]", szpfx, (unsigned long long)target);
        return;
    }

    char base_str[32] = "";
    char idx_str[64]  = "";
    char disp_str[32] = "";

    if (rm_low == 4) {
        /* SIB */
        int base_low = d->sib & 7;
        if (d->modrm_mod == 0 && base_low == 5) {
            /* no base, just displacement */
            snprintf(disp_str, sizeof disp_str, "%llX",
                     (unsigned long long)(uint64_t)(uint32_t)d->disp);
        } else {
            snprintf(base_str, sizeof base_str, "%s",
                     reg64[d->sib_base]);
        }
        if (d->sib_index != 4) {
            static const char *scales[] = {"","*2","*4","*8"};
            snprintf(idx_str, sizeof idx_str, "+%s%s",
                     reg64[d->sib_index], scales[d->sib_scale]);
        }
    } else {
        snprintf(base_str, sizeof base_str, "%s",
                 reg64[d->modrm_rm]);
    }

    if (d->disp_size && d->disp != 0 && !(d->modrm_mod == 0 && rm_low == 4 && (d->sib & 7) == 5)) {
        if (d->disp >= 0)
            snprintf(disp_str, sizeof disp_str, "+%llX",
                     (unsigned long long)d->disp);
        else
            snprintf(disp_str, sizeof disp_str, "-%llX",
                     (unsigned long long)(-d->disp));
    }

    snprintf(buf, sz, "%s[%s%s%s]", szpfx, base_str, idx_str, disp_str);
}

/* ------------------------------------------------------------------ */
/* Determine operand size                                             */
/* ------------------------------------------------------------------ */

static int op_size(dstate_t *d, int is8)
{
    if (is8) return 8;
    if (d->rex_w) return 64;
    if (d->pfx_66) return 16;
    return 32;
}

static int op_size_default64(dstate_t *d)
{
    /* For PUSH/POP/CALL/JMP, default is 64-bit in long mode */
    if (d->pfx_66) return 16;
    return 64;
}

/* ------------------------------------------------------------------ */
/* Main disassembler                                                  */
/* ------------------------------------------------------------------ */

int disasm_one(const uint8_t *code, uint64_t addr, char *out, size_t outsz)
{
    dstate_t ds;
    memset(&ds, 0, sizeof ds);
    ds.code = code;
    ds.max  = 15;
    ds.addr = addr;
    ds.seg_override = -1;

    dstate_t *d = &ds;

    /* Decode prefixes */
    for (;;) {
        uint8_t b = peek(d);
        if (b == 0x66)      { d->pfx_66 = 1; fetch(d); }
        else if (b == 0x67) { d->pfx_67 = 1; fetch(d); }
        else if (b == 0xF2) { d->pfx_f2 = 1; fetch(d); }
        else if (b == 0xF3) { d->pfx_f3 = 1; fetch(d); }
        else if (b == 0x26) { d->seg_override = 0; fetch(d); }
        else if (b == 0x2E) { d->seg_override = 1; fetch(d); }
        else if (b == 0x36) { d->seg_override = 2; fetch(d); }
        else if (b == 0x3E) { d->seg_override = 3; fetch(d); }
        else if (b == 0x64) { d->seg_override = 4; fetch(d); }
        else if (b == 0x65) { d->seg_override = 5; fetch(d); }
        else break;
    }

    /* REX prefix */
    uint8_t b = peek(d);
    if (b >= 0x40 && b <= 0x4F) {
        d->has_rex = 1;
        d->rex_w = (b >> 3) & 1;
        d->rex_r = (b >> 2) & 1;
        d->rex_x = (b >> 1) & 1;
        d->rex_b = b & 1;
        fetch(d);
    }

    /* Opcode */
    uint8_t op = fetch(d);
    int two_byte = 0;

    if (op == 0x0F) {
        two_byte = 1;
        op = fetch(d);
    }

    char mnem[32] = "";
    char ops[192] = "";

    if (!two_byte) {
        /* ============================================================ */
        /* One-byte opcodes                                             */
        /* ============================================================ */

        if ((op & 0xFC) == 0x00) {
            /* 00-03: ADD r/m,r / r,r/m */
            decode_modrm(d);
            int w = op & 1;
            int dir = (op >> 1) & 1;
            int bits = op_size(d, !w);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d, rm, sizeof rm, bits);
            const char *r = regname(d->modrm_reg, bits, d->has_rex);
            snprintf(mnem, sizeof mnem, "ADD");
            if (dir) snprintf(ops, sizeof ops, "%s,%s", r, rm);
            else     snprintf(ops, sizeof ops, "%s,%s", rm, r);
        }
        else if (op == 0x04) {
            int32_t imm = fetch_imm8(d);
            snprintf(mnem, sizeof mnem, "ADD");
            snprintf(ops, sizeof ops, "AL,%02X", (uint8_t)imm);
        }
        else if (op == 0x05) {
            int32_t imm = fetch_imm32(d);
            int bits = op_size(d, 0);
            snprintf(mnem, sizeof mnem, "ADD");
            snprintf(ops, sizeof ops, "%s,%X",
                     bits==64?"RAX":bits==16?"AX":"EAX", (uint32_t)imm);
        }
        else if ((op & 0xFC) == 0x08) {
            decode_modrm(d); int w = op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"OR");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0x0C) { snprintf(mnem,sizeof mnem,"OR"); snprintf(ops,sizeof ops,"AL,%02X",(uint8_t)fetch_imm8(d)); }
        else if (op == 0x0D) { int32_t i=fetch_imm32(d); int bits=op_size(d,0); snprintf(mnem,sizeof mnem,"OR");
                               snprintf(ops,sizeof ops,"%s,%X",bits==64?"RAX":bits==16?"AX":"EAX",(uint32_t)i); }
        else if ((op & 0xFC) == 0x10) {
            decode_modrm(d); int w=op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"ADC");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if ((op & 0xFC) == 0x18) {
            decode_modrm(d); int w=op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"SBB");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if ((op & 0xFC) == 0x20) {
            decode_modrm(d); int w=op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"AND");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0x24) { snprintf(mnem,sizeof mnem,"AND"); snprintf(ops,sizeof ops,"AL,%02X",(uint8_t)fetch_imm8(d)); }
        else if (op == 0x25) { int32_t i=fetch_imm32(d); int bits=op_size(d,0); snprintf(mnem,sizeof mnem,"AND");
                               snprintf(ops,sizeof ops,"%s,%X",bits==64?"RAX":bits==16?"AX":"EAX",(uint32_t)i); }
        else if ((op & 0xFC) == 0x28) {
            decode_modrm(d); int w=op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"SUB");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0x2C) { snprintf(mnem,sizeof mnem,"SUB"); snprintf(ops,sizeof ops,"AL,%02X",(uint8_t)fetch_imm8(d)); }
        else if (op == 0x2D) { int32_t i=fetch_imm32(d); int bits=op_size(d,0); snprintf(mnem,sizeof mnem,"SUB");
                               snprintf(ops,sizeof ops,"%s,%X",bits==64?"RAX":bits==16?"AX":"EAX",(uint32_t)i); }
        else if ((op & 0xFC) == 0x30) {
            decode_modrm(d); int w=op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"XOR");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0x34) { snprintf(mnem,sizeof mnem,"XOR"); snprintf(ops,sizeof ops,"AL,%02X",(uint8_t)fetch_imm8(d)); }
        else if (op == 0x35) { int32_t i=fetch_imm32(d); int bits=op_size(d,0); snprintf(mnem,sizeof mnem,"XOR");
                               snprintf(ops,sizeof ops,"%s,%X",bits==64?"RAX":bits==16?"AX":"EAX",(uint32_t)i); }
        else if ((op & 0xFC) == 0x38) {
            decode_modrm(d); int w=op&1; int dir=(op>>1)&1; int bits=op_size(d,!w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"CMP");
            if(dir) snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
            else    snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0x3C) { snprintf(mnem,sizeof mnem,"CMP"); snprintf(ops,sizeof ops,"AL,%02X",(uint8_t)fetch_imm8(d)); }
        else if (op == 0x3D) { int32_t i=fetch_imm32(d); int bits=op_size(d,0); snprintf(mnem,sizeof mnem,"CMP");
                               snprintf(ops,sizeof ops,"%s,%X",bits==64?"RAX":bits==16?"AX":"EAX",(uint32_t)i); }
        else if (op >= 0x50 && op <= 0x57) {
            int reg = (op - 0x50) | (d->rex_b << 3);
            int bits = op_size_default64(d);
            snprintf(mnem, sizeof mnem, "PUSH");
            snprintf(ops, sizeof ops, "%s", regname(reg, bits, d->has_rex));
        }
        else if (op >= 0x58 && op <= 0x5F) {
            int reg = (op - 0x58) | (d->rex_b << 3);
            int bits = op_size_default64(d);
            snprintf(mnem, sizeof mnem, "POP");
            snprintf(ops, sizeof ops, "%s", regname(reg, bits, d->has_rex));
        }
        else if (op == 0x63) {
            /* MOVSXD */
            decode_modrm(d);
            int dbits = d->rex_w ? 64 : 32;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,32,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,32);
            snprintf(mnem,sizeof mnem,"MOVSXD");
            snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,dbits,d->has_rex),rm);
        }
        else if (op == 0x68) {
            int32_t imm = fetch_imm32(d);
            snprintf(mnem, sizeof mnem, "PUSH");
            snprintf(ops, sizeof ops, "%X", (uint32_t)imm);
        }
        else if (op == 0x69) {
            decode_modrm(d);
            int bits = op_size(d,0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            int32_t imm = fetch_imm32(d);
            snprintf(mnem,sizeof mnem,"IMUL");
            snprintf(ops,sizeof ops,"%s,%s,%X",regname(d->modrm_reg,bits,d->has_rex),rm,(uint32_t)imm);
        }
        else if (op == 0x6A) {
            int8_t imm = (int8_t)fetch(d);
            snprintf(mnem, sizeof mnem, "PUSH");
            snprintf(ops, sizeof ops, "%02X", (uint8_t)imm);
        }
        else if (op == 0x6B) {
            decode_modrm(d);
            int bits = op_size(d,0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            int8_t imm = (int8_t)fetch(d);
            snprintf(mnem,sizeof mnem,"IMUL");
            snprintf(ops,sizeof ops,"%s,%s,%02X",regname(d->modrm_reg,bits,d->has_rex),rm,(uint8_t)imm);
        }
        else if (op >= 0x70 && op <= 0x7F) {
            int8_t rel = (int8_t)fetch(d);
            uint64_t target = addr + (uint64_t)d->pos + (int64_t)rel;
            snprintf(mnem, sizeof mnem, "J%s", cc_names[op - 0x70]);
            snprintf(ops, sizeof ops, "%016llX", (unsigned long long)target);
        }
        else if (op == 0x80) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,8);
            int32_t imm = fetch_imm8(d);
            const char *name = grp1_names[reg];
            if (reg == 0 && name == NULL) name = "???";
            snprintf(mnem, sizeof mnem, "%s", name);
            snprintf(ops, sizeof ops, "%s,%02X", rm, (uint8_t)imm);
        }
        else if (op == 0x81) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            int32_t imm = fetch_imm32(d);
            snprintf(mnem, sizeof mnem, "%s", grp1_names[reg]);
            snprintf(ops, sizeof ops, "%s,%X", rm, (uint32_t)imm);
        }
        else if (op == 0x83) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            int32_t imm = fetch_imm8(d);
            snprintf(mnem, sizeof mnem, "%s", grp1_names[reg]);
            snprintf(ops, sizeof ops, "%s,%02X", rm, (uint8_t)imm);
        }
        else if (op == 0x84 || op == 0x85) {
            decode_modrm(d);
            int bits = op_size(d, op == 0x84);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "TEST");
            snprintf(ops, sizeof ops, "%s,%s", rm, regname(d->modrm_reg, bits, d->has_rex));
        }
        else if (op == 0x86 || op == 0x87) {
            decode_modrm(d);
            int bits = op_size(d, op == 0x86);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "XCHG");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if ((op & 0xFC) == 0x88) {
            /* 88-8B: MOV r/m,r / r,r/m */
            decode_modrm(d);
            int w = op & 1;
            int dir = (op >> 1) & 1;
            int bits = op_size(d, !w);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            const char *r = regname(d->modrm_reg, bits, d->has_rex);
            snprintf(mnem, sizeof mnem, "MOV");
            if (dir) snprintf(ops, sizeof ops, "%s,%s", r, rm);
            else     snprintf(ops, sizeof ops, "%s,%s", rm, r);
        }
        else if (op == 0x8D) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; fmt_mem(d, rm, sizeof rm, 0);  /* no size prefix for LEA */
            snprintf(mnem, sizeof mnem, "LEA");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op == 0x8F) {
            decode_modrm(d);
            int bits = op_size_default64(d);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "POP");
            snprintf(ops, sizeof ops, "%s", rm);
        }
        else if (op == 0x90) {
            if (d->has_rex && d->rex_b) {
                snprintf(mnem, sizeof mnem, "XCHG");
                snprintf(ops, sizeof ops, "RAX,%s", reg64[8|d->rex_b]);
            } else if (d->pfx_f3) {
                snprintf(mnem, sizeof mnem, "PAUSE");
            } else {
                snprintf(mnem, sizeof mnem, "NOP");
            }
        }
        else if (op >= 0x91 && op <= 0x97) {
            int reg = (op - 0x90) | (d->rex_b << 3);
            int bits = op_size(d, 0);
            if (d->rex_w) bits = 64;
            snprintf(mnem, sizeof mnem, "XCHG");
            snprintf(ops, sizeof ops, "%s,%s",
                     regname(0, bits, d->has_rex), regname(reg, bits, d->has_rex));
        }
        else if (op == 0x98) {
            if (d->rex_w) snprintf(mnem, sizeof mnem, "CDQE");
            else if (d->pfx_66) snprintf(mnem, sizeof mnem, "CBW");
            else snprintf(mnem, sizeof mnem, "CWDE");
        }
        else if (op == 0x99) {
            if (d->rex_w) snprintf(mnem, sizeof mnem, "CQO");
            else if (d->pfx_66) snprintf(mnem, sizeof mnem, "CWD");
            else snprintf(mnem, sizeof mnem, "CDQ");
        }
        else if (op == 0xA8) {
            snprintf(mnem,sizeof mnem,"TEST");
            snprintf(ops,sizeof ops,"AL,%02X",(uint8_t)fetch_imm8(d));
        }
        else if (op == 0xA9) {
            int32_t i=fetch_imm32(d); int bits=op_size(d,0);
            snprintf(mnem,sizeof mnem,"TEST");
            snprintf(ops,sizeof ops,"%s,%X",bits==64?"RAX":bits==16?"AX":"EAX",(uint32_t)i);
        }
        else if (op >= 0xB0 && op <= 0xB7) {
            int reg = (op - 0xB0) | (d->rex_b << 3);
            uint8_t imm = fetch(d);
            snprintf(mnem, sizeof mnem, "MOV");
            snprintf(ops, sizeof ops, "%s,%02X", regname(reg, 8, d->has_rex), imm);
        }
        else if (op >= 0xB8 && op <= 0xBF) {
            int reg = (op - 0xB8) | (d->rex_b << 3);
            if (d->rex_w) {
                int64_t imm = fetch_imm64(d);
                snprintf(mnem, sizeof mnem, "MOV");
                snprintf(ops, sizeof ops, "%s,%016llX",
                         regname(reg, 64, d->has_rex),
                         (unsigned long long)(uint64_t)imm);
            } else {
                int bits = d->pfx_66 ? 16 : 32;
                if (bits == 16) {
                    int32_t imm = fetch_imm16(d);
                    snprintf(mnem, sizeof mnem, "MOV");
                    snprintf(ops, sizeof ops, "%s,%04X",
                             regname(reg, 16, d->has_rex), (uint16_t)imm);
                } else {
                    int32_t imm = fetch_imm32(d);
                    snprintf(mnem, sizeof mnem, "MOV");
                    snprintf(ops, sizeof ops, "%s,%08X",
                             regname(reg, 32, d->has_rex), (uint32_t)imm);
                }
            }
        }
        else if (op == 0xC0 || op == 0xC1) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, op == 0xC0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            uint8_t imm = fetch(d);
            snprintf(mnem, sizeof mnem, "%s", grp2_names[reg]);
            snprintf(ops, sizeof ops, "%s,%02X", rm, imm);
        }
        else if (op == 0xC3) {
            snprintf(mnem, sizeof mnem, "RET");
        }
        else if (op == 0xC6) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            if (reg == 0) {
                char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                              else fmt_mem(d,rm,sizeof rm,8);
                uint8_t imm = fetch(d);
                snprintf(mnem, sizeof mnem, "MOV");
                snprintf(ops, sizeof ops, "%s,%02X", rm, imm);
            } else {
                snprintf(mnem, sizeof mnem, "???");
            }
        }
        else if (op == 0xC7) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            if (reg == 0) {
                int bits = op_size(d, 0);
                char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                              else fmt_mem(d,rm,sizeof rm,bits);
                int32_t imm = fetch_imm32(d);
                snprintf(mnem, sizeof mnem, "MOV");
                snprintf(ops, sizeof ops, "%s,%X", rm, (uint32_t)imm);
            } else {
                snprintf(mnem, sizeof mnem, "???");
            }
        }
        else if (op == 0xC9) { snprintf(mnem, sizeof mnem, "LEAVE"); }
        else if (op == 0xCC) { snprintf(mnem, sizeof mnem, "INT3"); }
        else if (op == 0xCD) { uint8_t n = fetch(d); snprintf(mnem,sizeof mnem,"INT"); snprintf(ops,sizeof ops,"%02X",n); }
        else if (op == 0xD0 || op == 0xD1) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, op == 0xD0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "%s", grp2_names[reg]);
            snprintf(ops, sizeof ops, "%s,1", rm);
        }
        else if (op == 0xD2 || op == 0xD3) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, op == 0xD2);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "%s", grp2_names[reg]);
            snprintf(ops, sizeof ops, "%s,CL", rm);
        }
        else if (op == 0xE8) {
            int32_t rel = fetch_imm32(d);
            uint64_t target = addr + (uint64_t)d->pos + (int64_t)rel;
            snprintf(mnem, sizeof mnem, "CALL");
            snprintf(ops, sizeof ops, "%016llX", (unsigned long long)target);
        }
        else if (op == 0xE9) {
            int32_t rel = fetch_imm32(d);
            uint64_t target = addr + (uint64_t)d->pos + (int64_t)rel;
            snprintf(mnem, sizeof mnem, "JMP");
            snprintf(ops, sizeof ops, "%016llX", (unsigned long long)target);
        }
        else if (op == 0xEB) {
            int8_t rel = (int8_t)fetch(d);
            uint64_t target = addr + (uint64_t)d->pos + (int64_t)rel;
            snprintf(mnem, sizeof mnem, "JMP");
            snprintf(ops, sizeof ops, "%016llX", (unsigned long long)target);
        }
        else if (op == 0xF6) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,8);
            if (grp3_names[reg]) {
                snprintf(mnem, sizeof mnem, "%s", grp3_names[reg]);
                if (reg == 0) {
                    uint8_t imm = fetch(d);
                    snprintf(ops, sizeof ops, "%s,%02X", rm, imm);
                } else {
                    snprintf(ops, sizeof ops, "%s", rm);
                }
            } else { snprintf(mnem, sizeof mnem, "???"); }
        }
        else if (op == 0xF7) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            if (grp3_names[reg]) {
                snprintf(mnem, sizeof mnem, "%s", grp3_names[reg]);
                if (reg == 0) {
                    int32_t imm = fetch_imm32(d);
                    snprintf(ops, sizeof ops, "%s,%X", rm, (uint32_t)imm);
                } else {
                    snprintf(ops, sizeof ops, "%s", rm);
                }
            } else { snprintf(mnem, sizeof mnem, "???"); }
        }
        else if (op == 0xFE) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,8);
            if (grp4_names[reg]) {
                snprintf(mnem, sizeof mnem, "%s", grp4_names[reg]);
                snprintf(ops, sizeof ops, "%s", rm);
            } else { snprintf(mnem, sizeof mnem, "???"); }
        }
        else if (op == 0xFF) {
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = (reg == 2 || reg == 4 || reg == 6) ? op_size_default64(d) : op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            if (grp5_names[reg]) {
                snprintf(mnem, sizeof mnem, "%s", grp5_names[reg]);
                snprintf(ops, sizeof ops, "%s", rm);
            } else { snprintf(mnem, sizeof mnem, "???"); }
        }
        /* String instructions */
        else if (op == 0xA4) { snprintf(mnem,sizeof mnem,"%sMOVSB",d->pfx_f3?"REP ":d->pfx_f2?"REPNE ":""); }
        else if (op == 0xA5) { snprintf(mnem,sizeof mnem,"%sMOVS%c",d->pfx_f3?"REP ":d->pfx_f2?"REPNE ":"",d->rex_w?'Q':d->pfx_66?'W':'D'); }
        else if (op == 0xA6) { snprintf(mnem,sizeof mnem,"%sCMPSB",d->pfx_f3?"REPE ":d->pfx_f2?"REPNE ":""); }
        else if (op == 0xA7) { snprintf(mnem,sizeof mnem,"%sCMPS%c",d->pfx_f3?"REPE ":d->pfx_f2?"REPNE ":"",d->rex_w?'Q':d->pfx_66?'W':'D'); }
        else if (op == 0xAA) { snprintf(mnem,sizeof mnem,"%sSTOSB",d->pfx_f3?"REP ":""); }
        else if (op == 0xAB) { snprintf(mnem,sizeof mnem,"%sSTOS%c",d->pfx_f3?"REP ":"",d->rex_w?'Q':d->pfx_66?'W':'D'); }
        else if (op == 0xAC) { snprintf(mnem,sizeof mnem,"%sLODSB",d->pfx_f3?"REP ":""); }
        else if (op == 0xAD) { snprintf(mnem,sizeof mnem,"%sLODS%c",d->pfx_f3?"REP ":"",d->rex_w?'Q':d->pfx_66?'W':'D'); }
        else if (op == 0xAE) { snprintf(mnem,sizeof mnem,"%sSCASB",d->pfx_f3?"REPE ":d->pfx_f2?"REPNE ":""); }
        else if (op == 0xAF) { snprintf(mnem,sizeof mnem,"%sSCAS%c",d->pfx_f3?"REPE ":d->pfx_f2?"REPNE ":"",d->rex_w?'Q':d->pfx_66?'W':'D'); }
        /* Misc */
        else if (op == 0xC2) { uint16_t imm=(uint16_t)fetch_imm16(d); snprintf(mnem,sizeof mnem,"RET"); snprintf(ops,sizeof ops,"%04X",imm); }
        else if (op == 0xCB) { snprintf(mnem,sizeof mnem,"RETF"); }
        else if (op == 0xF4) { snprintf(mnem,sizeof mnem,"HLT"); }
        else if (op == 0xF5) { snprintf(mnem,sizeof mnem,"CMC"); }
        else if (op == 0xF8) { snprintf(mnem,sizeof mnem,"CLC"); }
        else if (op == 0xF9) { snprintf(mnem,sizeof mnem,"STC"); }
        else if (op == 0xFA) { snprintf(mnem,sizeof mnem,"CLI"); }
        else if (op == 0xFB) { snprintf(mnem,sizeof mnem,"STI"); }
        else if (op == 0xFC) { snprintf(mnem,sizeof mnem,"CLD"); }
        else if (op == 0xFD) { snprintf(mnem,sizeof mnem,"STD"); }
        else {
            /* Unknown */
        }
    } else {
        /* ============================================================ */
        /* Two-byte opcodes (0F xx)                                     */
        /* ============================================================ */

        if (op == 0x05) {
            snprintf(mnem, sizeof mnem, "SYSCALL");
        }
        else if (op == 0x07) {
            snprintf(mnem, sizeof mnem, "SYSRET");
        }
        else if (op == 0x1E) {
            /* 0F 1E - ENDBR64/ENDBR32 (with F3 prefix) or NOP r/m */
            decode_modrm(d);
            if (d->pfx_f3 && d->modrm == 0xFA) {
                snprintf(mnem, sizeof mnem, "ENDBR64");
            } else if (d->pfx_f3 && d->modrm == 0xFB) {
                snprintf(mnem, sizeof mnem, "ENDBR32");
            } else {
                snprintf(mnem, sizeof mnem, "NOP");
                int bits = op_size(d, 0);
                char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                              else fmt_mem(d,rm,sizeof rm,bits);
                snprintf(ops, sizeof ops, "%s", rm);
            }
        }
        else if (op == 0x1F) {
            /* NOP r/m (multi-byte NOP) */
            decode_modrm(d);
            snprintf(mnem, sizeof mnem, "NOP");
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(ops, sizeof ops, "%s", rm);
        }
        else if (op >= 0x40 && op <= 0x4F) {
            /* CMOVcc */
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "CMOV%s", cc_names[op - 0x40]);
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op >= 0x80 && op <= 0x8F) {
            /* Jcc rel32 */
            int32_t rel = fetch_imm32(d);
            uint64_t target = addr + (uint64_t)d->pos + (int64_t)rel;
            snprintf(mnem, sizeof mnem, "J%s", cc_names[op - 0x80]);
            snprintf(ops, sizeof ops, "%016llX", (unsigned long long)target);
        }
        else if (op >= 0x90 && op <= 0x9F) {
            /* SETcc */
            decode_modrm(d);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,8);
            snprintf(mnem, sizeof mnem, "SET%s", cc_names[op - 0x90]);
            snprintf(ops, sizeof ops, "%s", rm);
        }
        else if (op == 0xAF) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "IMUL");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op == 0xB6) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            if (d->rex_w) bits = 64;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,8);
            snprintf(mnem, sizeof mnem, "MOVZX");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op == 0xB7) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            if (d->rex_w) bits = 64;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,16,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,16);
            snprintf(mnem, sizeof mnem, "MOVZX");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op == 0xBE) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            if (d->rex_w) bits = 64;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,8,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,8);
            snprintf(mnem, sizeof mnem, "MOVSX");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op == 0xBF) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            if (d->rex_w) bits = 64;
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,16,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,16);
            snprintf(mnem, sizeof mnem, "MOVSX");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg, bits, d->has_rex), rm);
        }
        else if (op == 0xBA) {
            /* Group 8: BT/BTS/BTR/BTC */
            decode_modrm(d);
            int reg = (d->modrm >> 3) & 7;
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            uint8_t imm = fetch(d);
            static const char *bt_names[] = {NULL,NULL,NULL,NULL,"BT","BTS","BTR","BTC"};
            if (reg >= 4 && bt_names[reg]) {
                snprintf(mnem, sizeof mnem, "%s", bt_names[reg]);
                snprintf(ops, sizeof ops, "%s,%02X", rm, imm);
            } else { snprintf(mnem, sizeof mnem, "???"); }
        }
        else if (op == 0xA2) { snprintf(mnem, sizeof mnem, "CPUID"); }
        else if (op == 0x31) { snprintf(mnem, sizeof mnem, "RDTSC"); }
        else if (op == 0xA3) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"BT");
            snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0xAB) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"BTS");
            snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0xB3) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"BTR");
            snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0xBB) {
            decode_modrm(d);
            int bits = op_size(d, 0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"BTC");
            snprintf(ops,sizeof ops,"%s,%s",rm,regname(d->modrm_reg,bits,d->has_rex));
        }
        else if (op == 0xBC) {
            decode_modrm(d); int bits=op_size(d,0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"BSF");
            snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
        }
        else if (op == 0xBD) {
            decode_modrm(d); int bits=op_size(d,0);
            char rm[128]; if(d->modrm_mod==3)snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
                          else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem,sizeof mnem,"BSR");
            snprintf(ops,sizeof ops,"%s,%s",regname(d->modrm_reg,bits,d->has_rex),rm);
        }
        /* ------------------------------------------------------------ */
        /* SSE / SSE2 instructions (0F xx with prefix selection)        */
        /* ------------------------------------------------------------ */

        /* Helper macros:
           SSE arithmetic/logical all follow the same pattern:
           [prefix] 0F opcode modrm
           prefix selects variant: none=PS, 66=PD, F3=SS, F2=SD */

        else if (op == 0x10) {
            decode_modrm(d);
            const char *xr = xmm_names[d->modrm_reg];
            char rm[128];
            if (d->modrm_mod == 3) snprintf(rm, sizeof rm, "%s", xmm_names[d->modrm_rm]);
            else if (d->pfx_f3) fmt_mem(d, rm, sizeof rm, 32);
            else if (d->pfx_f2) fmt_mem(d, rm, sizeof rm, 64);
            else fmt_mem(d, rm, sizeof rm, 0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "MOVSS" : d->pfx_f2 ? "MOVSD" : d->pfx_66 ? "MOVUPD" : "MOVUPS");
            snprintf(ops, sizeof ops, "%s,%s", xr, rm);
        }
        else if (op == 0x11) {
            decode_modrm(d);
            const char *xr = xmm_names[d->modrm_reg];
            char rm[128];
            if (d->modrm_mod == 3) snprintf(rm, sizeof rm, "%s", xmm_names[d->modrm_rm]);
            else if (d->pfx_f3) fmt_mem(d, rm, sizeof rm, 32);
            else if (d->pfx_f2) fmt_mem(d, rm, sizeof rm, 64);
            else fmt_mem(d, rm, sizeof rm, 0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "MOVSS" : d->pfx_f2 ? "MOVSD" : d->pfx_66 ? "MOVUPD" : "MOVUPS");
            snprintf(ops, sizeof ops, "%s,%s", rm, xr);
        }
        else if (op == 0x12) {
            decode_modrm(d);
            const char *xr = xmm_names[d->modrm_reg];
            char rm[128];
            if (d->modrm_mod == 3) snprintf(rm, sizeof rm, "%s", xmm_names[d->modrm_rm]);
            else fmt_mem(d, rm, sizeof rm, 64);
            if (d->pfx_f3) { snprintf(mnem, sizeof mnem, "MOVSLDUP"); snprintf(ops, sizeof ops, "%s,%s", xr, rm); }
            else if (d->pfx_f2) { snprintf(mnem, sizeof mnem, "MOVDDUP"); snprintf(ops, sizeof ops, "%s,%s", xr, rm); }
            else if (d->pfx_66) { snprintf(mnem, sizeof mnem, "MOVLPD"); snprintf(ops, sizeof ops, "%s,%s", xr, rm); }
            else if (d->modrm_mod == 3) { snprintf(mnem, sizeof mnem, "MOVHLPS"); snprintf(ops, sizeof ops, "%s,%s", xr, rm); }
            else { snprintf(mnem, sizeof mnem, "MOVLPS"); snprintf(ops, sizeof ops, "%s,%s", xr, rm); }
        }
        else if (op == 0x13) {
            decode_modrm(d);
            char rm[128]; fmt_mem(d, rm, sizeof rm, 64);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "MOVLPD" : "MOVLPS");
            snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
        }
        else if (op == 0x14) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "UNPCKLPD" : "UNPCKLPS");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x15) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "UNPCKHPD" : "UNPCKHPS");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x16) {
            decode_modrm(d);
            const char *xr = xmm_names[d->modrm_reg];
            char rm[128];
            if (d->modrm_mod == 3) snprintf(rm, sizeof rm, "%s", xmm_names[d->modrm_rm]);
            else fmt_mem(d, rm, sizeof rm, 64);
            if (d->pfx_f3) { snprintf(mnem, sizeof mnem, "MOVSHDUP"); }
            else if (d->pfx_66) { snprintf(mnem, sizeof mnem, "MOVHPD"); }
            else if (d->modrm_mod == 3) { snprintf(mnem, sizeof mnem, "MOVLHPS"); }
            else { snprintf(mnem, sizeof mnem, "MOVHPS"); }
            snprintf(ops, sizeof ops, "%s,%s", xr, rm);
        }
        else if (op == 0x17) {
            decode_modrm(d);
            char rm[128]; fmt_mem(d, rm, sizeof rm, 64);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "MOVHPD" : "MOVHPS");
            snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
        }
        else if (op == 0x28) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "MOVAPD" : "MOVAPS");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x29) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "MOVAPD" : "MOVAPS");
            snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
        }
        else if (op == 0x2A) {
            decode_modrm(d);
            int bits = d->rex_w ? 64 : 32;
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,bits,d->has_rex));
            else fmt_mem(d,rm,sizeof rm,bits);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "CVTSI2SS" : d->pfx_f2 ? "CVTSI2SD" : d->pfx_66 ? "CVTPI2PD" : "CVTPI2PS");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x2C) {
            decode_modrm(d);
            int bits = d->rex_w ? 64 : 32;
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "CVTTSS2SI" : d->pfx_f2 ? "CVTTSD2SI" : d->pfx_66 ? "CVTTPD2PI" : "CVTTPS2PI");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg,bits,d->has_rex), rm);
        }
        else if (op == 0x2D) {
            decode_modrm(d);
            int bits = d->rex_w ? 64 : 32;
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "CVTSS2SI" : d->pfx_f2 ? "CVTSD2SI" : d->pfx_66 ? "CVTPD2PI" : "CVTPS2PI");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg,bits,d->has_rex), rm);
        }
        else if (op == 0x2E) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm, d->pfx_66 ? 64 : 32);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "UCOMISD" : "UCOMISS");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x2F) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm, d->pfx_66 ? 64 : 32);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "COMISD" : "COMISS");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        /* SSE arithmetic: 0F 51-5F */
        else if (op >= 0x51 && op <= 0x5F && op != 0x52 && op != 0x53 && op != 0x5B) {
            static const char *sse_arith_names[16][4] = {
                /* none(PS)    66(PD)      F3(SS)      F2(SD) */
  /* 50 */ { NULL,       NULL,       NULL,       NULL       },
  /* 51 */ { "SQRTPS",   "SQRTPD",   "SQRTSS",   "SQRTSD"   },
  /* 52 */ { NULL,       NULL,       NULL,       NULL       },
  /* 53 */ { NULL,       NULL,       NULL,       NULL       },
  /* 54 */ { "ANDPS",    "ANDPD",    NULL,       NULL       },
  /* 55 */ { "ANDNPS",   "ANDNPD",   NULL,       NULL       },
  /* 56 */ { "ORPS",     "ORPD",     NULL,       NULL       },
  /* 57 */ { "XORPS",    "XORPD",    NULL,       NULL       },
  /* 58 */ { "ADDPS",    "ADDPD",    "ADDSS",    "ADDSD"    },
  /* 59 */ { "MULPS",    "MULPD",    "MULSS",    "MULSD"    },
  /* 5A */ { "CVTPS2PD", "CVTPD2PS", "CVTSS2SD", "CVTSD2SS" },
  /* 5B */ { NULL,       NULL,       NULL,       NULL       },
  /* 5C */ { "SUBPS",    "SUBPD",    "SUBSS",    "SUBSD"    },
  /* 5D */ { "MINPS",    "MINPD",    "MINSS",    "MINSD"    },
  /* 5E */ { "DIVPS",    "DIVPD",    "DIVSS",    "DIVSD"    },
  /* 5F */ { "MAXPS",    "MAXPD",    "MAXSS",    "MAXSD"    },
            };
            int idx = op - 0x50;
            int pfx = d->pfx_f2 ? 3 : d->pfx_f3 ? 2 : d->pfx_66 ? 1 : 0;
            const char *name = sse_arith_names[idx][pfx];
            if (name) {
                decode_modrm(d);
                char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
                else fmt_mem(d,rm,sizeof rm,0);
                snprintf(mnem, sizeof mnem, "%s", name);
                snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
            }
        }
        else if (op == 0x50) {
            decode_modrm(d);
            int bits = d->rex_w ? 64 : 32;
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "MOVMSKPD" : "MOVMSKPS");
            snprintf(ops, sizeof ops, "%s,%s", regname(d->modrm_reg,bits,d->has_rex), xmm_names[d->modrm_rm]);
        }
        /* MOVD/MOVQ: 0F 6E and 0F 7E */
        else if (op == 0x6E) {
            decode_modrm(d);
            if (d->rex_w) {
                char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,64,d->has_rex));
                else fmt_mem(d,rm,sizeof rm,64);
                snprintf(mnem, sizeof mnem, "MOVQ");
                snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
            } else {
                char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,32,d->has_rex));
                else fmt_mem(d,rm,sizeof rm,32);
                snprintf(mnem, sizeof mnem, "MOVD");
                snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
            }
        }
        else if (op == 0x7E) {
            decode_modrm(d);
            if (d->pfx_f3) {
                /* F3 0F 7E = MOVQ xmm, xmm/m64 */
                char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
                else fmt_mem(d,rm,sizeof rm,64);
                snprintf(mnem, sizeof mnem, "MOVQ");
                snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
            } else if (d->rex_w) {
                char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,64,d->has_rex));
                else fmt_mem(d,rm,sizeof rm,64);
                snprintf(mnem, sizeof mnem, "MOVQ");
                snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
            } else {
                char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",regname(d->modrm_rm,32,d->has_rex));
                else fmt_mem(d,rm,sizeof rm,32);
                snprintf(mnem, sizeof mnem, "MOVD");
                snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
            }
        }
        /* MOVDQA/MOVDQU/MOVQ: 0F 6F and 0F 7F */
        else if (op == 0x6F) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "MOVDQU" : d->pfx_66 ? "MOVDQA" : "MOVQ");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x7F) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "MOVDQU" : d->pfx_66 ? "MOVDQA" : "MOVQ");
            snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
        }
        /* MOVQ: 66 0F D6 */
        else if (op == 0xD6 && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,64);
            snprintf(mnem, sizeof mnem, "MOVQ");
            snprintf(ops, sizeof ops, "%s,%s", rm, xmm_names[d->modrm_reg]);
        }
        /* PXOR, POR, PAND, PANDN, PCMPEQD */
        else if (op == 0xEF && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PXOR");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0xEB && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "POR");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0xDB && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PAND");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0xDF && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PANDN");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x76 && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PCMPEQD");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        /* PUNPCKLQDQ, PUNPCKHQDQ, PUNPCKLDQ */
        else if (op == 0x6C && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PUNPCKLQDQ");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x6D && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PUNPCKHQDQ");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0x62 && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PUNPCKLDQ");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        /* PSHUFD, PSHUFHW, PSHUFLW */
        else if (op == 0x70) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            uint8_t imm = fetch(d);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f2 ? "PSHUFLW" : d->pfx_f3 ? "PSHUFHW" : d->pfx_66 ? "PSHUFD" : "PSHUFW");
            snprintf(ops, sizeof ops, "%s,%s,%02X", xmm_names[d->modrm_reg], rm, imm);
        }
        /* SHUFPS, SHUFPD */
        else if (op == 0xC6) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            uint8_t imm = fetch(d);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_66 ? "SHUFPD" : "SHUFPS");
            snprintf(ops, sizeof ops, "%s,%s,%02X", xmm_names[d->modrm_reg], rm, imm);
        }
        /* CMPPS/CMPPD/CMPSS/CMPSD */
        else if (op == 0xC2) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            uint8_t imm = fetch(d);
            snprintf(mnem, sizeof mnem, "%s", d->pfx_f3 ? "CMPSS" : d->pfx_f2 ? "CMPSD" : d->pfx_66 ? "CMPPD" : "CMPPS");
            snprintf(ops, sizeof ops, "%s,%s,%02X", xmm_names[d->modrm_reg], rm, imm);
        }
        /* PADDD, PADDQ, PSUBD, PSUBQ, PMULLD-related */
        else if (op == 0xFE && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PADDD");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0xD4 && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PADDQ");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0xFA && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PSUBD");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else if (op == 0xFB && d->pfx_66) {
            decode_modrm(d);
            char rm[128]; if (d->modrm_mod==3) snprintf(rm,sizeof rm,"%s",xmm_names[d->modrm_rm]);
            else fmt_mem(d,rm,sizeof rm,0);
            snprintf(mnem, sizeof mnem, "PSUBQ");
            snprintf(ops, sizeof ops, "%s,%s", xmm_names[d->modrm_reg], rm);
        }
        else {
            /* Unknown two-byte opcode */
        }
    }

    if (mnem[0] == '\0') {
        /* Fallback: DB xx */
        d->pos = 1;  /* just the opcode byte */
        if (two_byte) d->pos = 2;
        snprintf(out, outsz, "DB      %02X", code[0]);
        return 1;
    }

    if (ops[0])
        snprintf(out, outsz, "%-12s%s", mnem, ops);
    else
        snprintf(out, outsz, "%s", mnem);

    return d->pos;
}

/* ------------------------------------------------------------------ */
/* U command                                                          */
/* ------------------------------------------------------------------ */

void cmd_unassemble(const char *args)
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
            end = start + UASM_DEFAULT - 1;
        }
    } else {
        start = g.cur_uasm;
        end   = start + UASM_DEFAULT - 1;
    }

    uint64_t addr = start;
    while (addr <= end) {
        uint8_t code[15];
        memset(code, 0, sizeof code);
        int avail = (int)(end - addr + 1);
        if (avail > 15) avail = 15;
        if (dbg_read(addr, code, (size_t)avail) != 0) {
            printf("Error reading at %016llX\n", (unsigned long long)addr);
            break;
        }

        char dis[256];
        int len = disasm_one(code, addr, dis, sizeof dis);
        if (len <= 0) { len = 1; snprintf(dis, sizeof dis, "DB      %02X", code[0]); }

        printf("%016llX ", (unsigned long long)addr);
        for (int i = 0; i < len; i++)
            printf("%02X", code[i]);
        for (int i = len; i < 10; i++)
            printf("  ");
        printf(" %s\n", dis);

        addr += (uint64_t)len;
    }

    g.cur_uasm = addr;
}
