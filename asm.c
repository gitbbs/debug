/*
 * debug64 - Inline x86-64 assembler (A command).
 * Supports common instructions; DB pseudo-instruction for raw bytes.
 */
#include "debug64.h"

/* ------------------------------------------------------------------ */
/* Register parsing                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *name;
    int idx;       /* 0-15 */
    int bits;      /* 8,16,32,64 */
    int need_rex;  /* 1 if SPL/BPL/SIL/DIL */
} asm_reg_t;

static const asm_reg_t asm_regs[] = {
    {"RAX",0,64,0},{"RCX",1,64,0},{"RDX",2,64,0},{"RBX",3,64,0},
    {"RSP",4,64,0},{"RBP",5,64,0},{"RSI",6,64,0},{"RDI",7,64,0},
    {"R8",8,64,0},{"R9",9,64,0},{"R10",10,64,0},{"R11",11,64,0},
    {"R12",12,64,0},{"R13",13,64,0},{"R14",14,64,0},{"R15",15,64,0},

    {"EAX",0,32,0},{"ECX",1,32,0},{"EDX",2,32,0},{"EBX",3,32,0},
    {"ESP",4,32,0},{"EBP",5,32,0},{"ESI",6,32,0},{"EDI",7,32,0},
    {"R8D",8,32,0},{"R9D",9,32,0},{"R10D",10,32,0},{"R11D",11,32,0},
    {"R12D",12,32,0},{"R13D",13,32,0},{"R14D",14,32,0},{"R15D",15,32,0},

    {"AX",0,16,0},{"CX",1,16,0},{"DX",2,16,0},{"BX",3,16,0},
    {"SP",4,16,0},{"BP",5,16,0},{"SI",6,16,0},{"DI",7,16,0},
    {"R8W",8,16,0},{"R9W",9,16,0},{"R10W",10,16,0},{"R11W",11,16,0},
    {"R12W",12,16,0},{"R13W",13,16,0},{"R14W",14,16,0},{"R15W",15,16,0},

    {"AL",0,8,0},{"CL",1,8,0},{"DL",2,8,0},{"BL",3,8,0},
    {"AH",4,8,0},{"CH",5,8,0},{"DH",6,8,0},{"BH",7,8,0},
    {"SPL",4,8,1},{"BPL",5,8,1},{"SIL",6,8,1},{"DIL",7,8,1},
    {"R8B",8,8,0},{"R9B",9,8,0},{"R10B",10,8,0},{"R11B",11,8,0},
    {"R12B",12,8,0},{"R13B",13,8,0},{"R14B",14,8,0},{"R15B",15,8,0},

    {NULL,0,0,0}
};

static const asm_reg_t *find_reg(const char *name)
{
    for (const asm_reg_t *r = asm_regs; r->name; r++) {
        if (strcasecmp(name, r->name) == 0)
            return r;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Tokenizer                                                          */
/* ------------------------------------------------------------------ */

static const char *skip_space(const char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

/* read_token currently unused - kept for potential future use */
/*
static int read_token(const char *p, char *buf, int max)
{
    int i = 0;
    p = skip_space(p);
    while (*p && *p != ',' && *p != ' ' && *p != '\t' && i < max - 1) {
        buf[i++] = (char)toupper((unsigned char)*p);
        p++;
    }
    buf[i] = '\0';
    return i;
}
*/

/* ------------------------------------------------------------------ */
/* Operand types                                                      */
/* ------------------------------------------------------------------ */

typedef enum {
    OT_NONE, OT_REG, OT_IMM, OT_MEM
} op_type_t;

typedef struct {
    op_type_t type;
    const asm_reg_t *reg;   /* for OT_REG */
    int64_t imm;            /* for OT_IMM */
    /* Memory: [base + index*scale + disp] */
    const asm_reg_t *base;
    const asm_reg_t *index;
    int scale;              /* 1,2,4,8 */
    int64_t disp;
    int mem_size;           /* forced size from PTR prefix: 8,16,32,64 or 0 */
} operand_t;

/* Parse a memory operand starting after '['.
   Expects: base, base+disp, base+index*scale+disp, etc.
   p points past '['. Returns pointer past ']'. */
static const char *parse_mem(const char *p, operand_t *op)
{
    op->type = OT_MEM;
    op->base = op->index = NULL;
    op->scale = 1;
    op->disp = 0;

    p = skip_space(p);

    /* Parse components separated by + and - */
    int sign = 1;
    while (*p && *p != ']') {
        p = skip_space(p);
        if (*p == '+') { sign = 1; p++; continue; }
        if (*p == '-') { sign = -1; p++; continue; }

        /* Try register */
        char tok[16];
        const char *save = p;
        int len = 0;
        while (*p && *p != '+' && *p != '-' && *p != '*' && *p != ']' && *p != ' ' && len < 15)
            tok[len++] = (char)toupper((unsigned char)*p++);
        tok[len] = '\0';

        const asm_reg_t *r = find_reg(tok);
        if (r) {
            p = skip_space(p);
            if (*p == '*') {
                p++;
                p = skip_space(p);
                /* Scale factor */
                char sf[4]; int si=0;
                while (isdigit((unsigned char)*p) && si < 3) sf[si++] = *p++;
                sf[si] = '\0';
                op->index = r;
                op->scale = atoi(sf);
            } else {
                if (!op->base)
                    op->base = r;
                else if (!op->index)
                    op->index = r;
                else
                    return NULL;  /* too many registers */
            }
        } else {
            /* Must be displacement (hex number) */
            p = save;
            char *end;
            uint64_t v = strtoull(p, &end, 16);
            if (end == p) return NULL;
            op->disp += sign * (int64_t)v;
            p = end;
        }
        sign = 1;
    }

    if (*p == ']') p++;
    return p;
}

/* Parse one operand. Returns pointer to remaining text. */
static const char *parse_operand(const char *p, operand_t *op)
{
    memset(op, 0, sizeof *op);
    op->type = OT_NONE;
    p = skip_space(p);
    if (!*p || *p == ';') return p;

    /* Check for size prefix: BYTE/WORD/DWORD/QWORD PTR */
    const char *save = p;
    char prefix[16];
    int pi = 0;
    while (isalpha((unsigned char)*p) && pi < 15)
        prefix[pi++] = (char)toupper((unsigned char)*p++);
    prefix[pi] = '\0';
    p = skip_space(p);

    int forced_size = 0;
    if (strcmp(prefix, "BYTE") == 0) forced_size = 8;
    else if (strcmp(prefix, "WORD") == 0) forced_size = 16;
    else if (strcmp(prefix, "DWORD") == 0) forced_size = 32;
    else if (strcmp(prefix, "QWORD") == 0) forced_size = 64;

    if (forced_size) {
        /* Expect PTR */
        char ptr[8]; int pti = 0;
        while (isalpha((unsigned char)*p) && pti < 7)
            ptr[pti++] = (char)toupper((unsigned char)*p++);
        ptr[pti] = '\0';
        if (strcmp(ptr, "PTR") != 0) { p = save; forced_size = 0; }
        else p = skip_space(p);
    } else {
        p = save;
    }

    p = skip_space(p);

    if (*p == '[') {
        p++;
        p = parse_mem(p, op);
        op->mem_size = forced_size;
        return p;
    }

    /* Try register */
    save = p;
    char tok[16]; pi = 0;
    while (*p && *p != ',' && *p != ' ' && *p != '\t' && *p != ';' && pi < 15)
        tok[pi++] = (char)toupper((unsigned char)*p++);
    tok[pi] = '\0';

    const asm_reg_t *r = find_reg(tok);
    if (r) {
        op->type = OT_REG;
        op->reg = r;
        return p;
    }

    /* Must be immediate (hex) */
    p = save;
    char *end;
    uint64_t v = strtoull(p, &end, 16);
    if (end == p) { op->type = OT_NONE; return p; }
    op->type = OT_IMM;
    op->imm = (int64_t)v;
    return end;
}

/* ------------------------------------------------------------------ */
/* Encoding helpers                                                   */
/* ------------------------------------------------------------------ */

static int emit_rex(uint8_t *out, int w, int r, int x, int b)
{
    uint8_t rex = 0x40 | (w ? 8 : 0) | (r ? 4 : 0) | (x ? 2 : 0) | (b ? 1 : 0);
    if (rex != 0x40 || w) { *out = rex; return 1; }
    return 0;
}

/* need_rex currently unused - kept for potential future use */
/*
static int need_rex(int w, int r_idx, int x_idx, int b_idx, int force)
{
    return w || (r_idx >= 8) || (x_idx >= 8) || (b_idx >= 8) || force;
}
*/

/* Encode ModR/M + SIB + displacement for a memory operand.
   reg_field: the /reg or register index for modrm.reg.
   Returns bytes written to out. */
static int encode_modrm_mem(const operand_t *op, int reg_field, uint8_t *out)
{
    int pos = 0;
    int mod, rm;
    int need_sib = 0;

    reg_field &= 7;  /* only low 3 bits in modrm */

    if (!op->base && !op->index) {
        /* Absolute address: use SIB with no base (mod=00, rm=100, base=101) */
        out[pos++] = (uint8_t)((0 << 6) | (reg_field << 3) | 4);
        out[pos++] = (uint8_t)((0 << 6) | (4 << 3) | 5);  /* no index, no base */
        /* 32-bit displacement */
        uint32_t d = (uint32_t)(int32_t)op->disp;
        out[pos++] = d & 0xFF; out[pos++] = (d>>8)&0xFF;
        out[pos++] = (d>>16)&0xFF; out[pos++] = (d>>24)&0xFF;
        return pos;
    }

    int base_idx = op->base ? (op->base->idx & 7) : 5;
    int index_idx = op->index ? (op->index->idx & 7) : 4;

    /* Need SIB? */
    if (op->index || (op->base && (op->base->idx & 7) == 4)) {
        need_sib = 1;
    }

    /* Determine mod */
    if (!op->base && op->index) {
        /* index*scale + disp32 */
        mod = 0;
        base_idx = 5;
    } else if (op->disp == 0 && base_idx != 5) {
        mod = 0;
    } else if (op->disp >= -128 && op->disp <= 127) {
        mod = 1;
    } else {
        mod = 2;
    }

    if (need_sib) {
        rm = 4;
        int sc = 0;
        if (op->scale == 2) sc = 1;
        else if (op->scale == 4) sc = 2;
        else if (op->scale == 8) sc = 3;

        out[pos++] = (uint8_t)((mod << 6) | (reg_field << 3) | rm);
        out[pos++] = (uint8_t)((sc << 6) | (index_idx << 3) | base_idx);
    } else {
        rm = base_idx;
        out[pos++] = (uint8_t)((mod << 6) | (reg_field << 3) | rm);
    }

    /* Displacement */
    if (mod == 0 && base_idx == 5) {
        uint32_t d = (uint32_t)(int32_t)op->disp;
        out[pos++] = d & 0xFF; out[pos++] = (d>>8)&0xFF;
        out[pos++] = (d>>16)&0xFF; out[pos++] = (d>>24)&0xFF;
    } else if (mod == 1) {
        out[pos++] = (uint8_t)(int8_t)op->disp;
    } else if (mod == 2) {
        uint32_t d = (uint32_t)(int32_t)op->disp;
        out[pos++] = d & 0xFF; out[pos++] = (d>>8)&0xFF;
        out[pos++] = (d>>16)&0xFF; out[pos++] = (d>>24)&0xFF;
    }

    return pos;
}

/* Encode ModR/M for reg-reg (mod=11) */
static int encode_modrm_rr(int reg_field, int rm_field, uint8_t *out)
{
    out[0] = (uint8_t)(0xC0 | ((reg_field & 7) << 3) | (rm_field & 7));
    return 1;
}

/* ------------------------------------------------------------------ */
/* ALU instructions: ADD OR ADC SBB AND SUB XOR CMP                   */
/* ------------------------------------------------------------------ */

static int alu_group(const char *mnem)
{
    static const char *names[] = {"ADD","OR","ADC","SBB","AND","SUB","XOR","CMP"};
    for (int i = 0; i < 8; i++)
        if (strcasecmp(mnem, names[i]) == 0) return i;
    return -1;
}

static int asm_alu(int grp, const operand_t *dst, const operand_t *src,
                   uint64_t addr, uint8_t *out)
{
    (void)addr;
    int pos = 0;

    if (dst->type == OT_REG && src->type == OT_REG) {
        /* reg, reg */
        int bits = dst->reg->bits;
        int w = (bits != 8) ? 1 : 0;
        int rexw = (bits == 64) ? 1 : 0;
        if (bits == 16) out[pos++] = 0x66;
        int n = emit_rex(out + pos, rexw, src->reg->idx >= 8, 0, dst->reg->idx >= 8);
        pos += n;
        out[pos++] = (uint8_t)((grp << 3) | (w ? 1 : 0));
        pos += encode_modrm_rr(src->reg->idx, dst->reg->idx, out + pos);
    }
    else if (dst->type == OT_REG && src->type == OT_IMM) {
        /* reg, imm */
        int bits = dst->reg->bits;
        int w = (bits != 8) ? 1 : 0;
        int rexw = (bits == 64) ? 1 : 0;
        if (bits == 16) out[pos++] = 0x66;

        /* Use AL/AX/EAX/RAX short form for accumulator */
        if (dst->reg->idx == 0 && bits != 8 && (src->imm < -128 || src->imm > 127)) {
            int n = emit_rex(out + pos, rexw, 0, 0, 0);
            pos += n;
            out[pos++] = (uint8_t)((grp << 3) | 5);
            uint32_t imm = (uint32_t)(int32_t)src->imm;
            out[pos++] = imm & 0xFF; out[pos++] = (imm >> 8) & 0xFF;
            out[pos++] = (imm >> 16) & 0xFF; out[pos++] = (imm >> 24) & 0xFF;
        }
        /* Sign-extended imm8 for non-byte operands */
        else if (w && src->imm >= -128 && src->imm <= 127) {
            int n = emit_rex(out + pos, rexw, 0, 0, dst->reg->idx >= 8);
            pos += n;
            out[pos++] = 0x83;
            pos += encode_modrm_rr(grp, dst->reg->idx, out + pos);
            out[pos++] = (uint8_t)(int8_t)src->imm;
        }
        else if (!w) {
            /* 8-bit */
            int n = emit_rex(out + pos, 0, 0, 0, dst->reg->idx >= 8);
            pos += n;
            if (dst->reg->idx == 0) {
                out[pos++] = (uint8_t)((grp << 3) | 4);
            } else {
                out[pos++] = 0x80;
                pos += encode_modrm_rr(grp, dst->reg->idx, out + pos);
            }
            out[pos++] = (uint8_t)(int8_t)src->imm;
        }
        else {
            int n = emit_rex(out + pos, rexw, 0, 0, dst->reg->idx >= 8);
            pos += n;
            out[pos++] = 0x81;
            pos += encode_modrm_rr(grp, dst->reg->idx, out + pos);
            uint32_t imm = (uint32_t)(int32_t)src->imm;
            out[pos++] = imm & 0xFF; out[pos++] = (imm >> 8) & 0xFF;
            out[pos++] = (imm >> 16) & 0xFF; out[pos++] = (imm >> 24) & 0xFF;
        }
    }
    else if (dst->type == OT_REG && src->type == OT_MEM) {
        int bits = dst->reg->bits;
        int w = (bits != 8) ? 1 : 0;
        int rexw = (bits == 64) ? 1 : 0;
        int base_hi = (src->base && src->base->idx >= 8) ? 1 : 0;
        int idx_hi = (src->index && src->index->idx >= 8) ? 1 : 0;
        if (bits == 16) out[pos++] = 0x66;
        int n = emit_rex(out + pos, rexw, dst->reg->idx >= 8, idx_hi, base_hi);
        pos += n;
        out[pos++] = (uint8_t)((grp << 3) | 2 | (w ? 1 : 0));
        pos += encode_modrm_mem(src, dst->reg->idx, out + pos);
    }
    else if (dst->type == OT_MEM && src->type == OT_REG) {
        int bits = src->reg->bits;
        int w = (bits != 8) ? 1 : 0;
        int rexw = (bits == 64) ? 1 : 0;
        int base_hi = (dst->base && dst->base->idx >= 8) ? 1 : 0;
        int idx_hi = (dst->index && dst->index->idx >= 8) ? 1 : 0;
        if (bits == 16) out[pos++] = 0x66;
        int n = emit_rex(out + pos, rexw, src->reg->idx >= 8, idx_hi, base_hi);
        pos += n;
        out[pos++] = (uint8_t)((grp << 3) | (w ? 1 : 0));
        pos += encode_modrm_mem(dst, src->reg->idx, out + pos);
    }
    else if (dst->type == OT_MEM && src->type == OT_IMM) {
        int bits = dst->mem_size;
        if (!bits) return -1;
        int w = (bits != 8) ? 1 : 0;
        int rexw = (bits == 64) ? 1 : 0;
        int base_hi = (dst->base && dst->base->idx >= 8) ? 1 : 0;
        int idx_hi = (dst->index && dst->index->idx >= 8) ? 1 : 0;
        if (bits == 16) out[pos++] = 0x66;
        int n = emit_rex(out + pos, rexw, 0, idx_hi, base_hi);
        pos += n;
        if (w && src->imm >= -128 && src->imm <= 127) {
            out[pos++] = 0x83;
            pos += encode_modrm_mem(dst, grp, out + pos);
            out[pos++] = (uint8_t)(int8_t)src->imm;
        } else if (!w) {
            out[pos++] = 0x80;
            pos += encode_modrm_mem(dst, grp, out + pos);
            out[pos++] = (uint8_t)(int8_t)src->imm;
        } else {
            out[pos++] = 0x81;
            pos += encode_modrm_mem(dst, grp, out + pos);
            uint32_t imm = (uint32_t)(int32_t)src->imm;
            out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
            out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
        }
    }
    else return -1;

    return pos;
}

/* ------------------------------------------------------------------ */
/* Main assembler entry point                                         */
/* ------------------------------------------------------------------ */

int asm_one(const char *text, uint64_t addr, uint8_t *out, size_t outsz)
{
    (void)outsz;
    char mnem[16];
    const char *p = skip_space(text);
    int mi = 0;
    while (*p && *p != ' ' && *p != '\t' && mi < 15)
        mnem[mi++] = (char)toupper((unsigned char)*p++);
    mnem[mi] = '\0';

    if (!mnem[0]) return -1;

    /* DB pseudo-instruction */
    if (strcmp(mnem, "DB") == 0) {
        uint8_t bytes[256];
        int n = parse_byte_list(p, bytes, (int)sizeof bytes);
        if (n <= 0) return -1;
        memcpy(out, bytes, (size_t)n);
        return n;
    }

    /* Parse operands */
    operand_t op1, op2;
    memset(&op1, 0, sizeof op1);
    memset(&op2, 0, sizeof op2);

    p = skip_space(p);
    if (*p && *p != ';') {
        p = parse_operand(p, &op1);
        p = skip_space(p);
        if (*p == ',') {
            p++;
            p = parse_operand(p, &op2);
        }
    }

    int pos = 0;

    /* ---- ALU group ---- */
    int grp = alu_group(mnem);
    if (grp >= 0)
        return asm_alu(grp, &op1, &op2, addr, out);

    /* ---- MOV ---- */
    if (strcmp(mnem, "MOV") == 0) {
        if (op1.type == OT_REG && op2.type == OT_REG) {
            int bits = op1.reg->bits;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, op2.reg->idx>=8, 0, op1.reg->idx>=8);
            pos += n;
            out[pos++] = (uint8_t)(0x88 | (w ? 1 : 0));
            pos += encode_modrm_rr(op2.reg->idx, op1.reg->idx, out+pos);
        }
        else if (op1.type == OT_REG && op2.type == OT_IMM) {
            int bits = op1.reg->bits;
            if (bits == 64) {
                /* MOV reg64, imm64: use B8+r with REX.W */
                int n = emit_rex(out+pos, 1, 0, 0, op1.reg->idx>=8);
                pos += n;
                out[pos++] = (uint8_t)(0xB8 | (op1.reg->idx & 7));
                /* Check if value fits in 32 bits (sign-extended) */
                if (op2.imm >= 0 && op2.imm <= 0xFFFFFFFF) {
                    /* Use C7 /0 for 32-bit sign-extended form */
                    pos = 0;
                    int n2 = emit_rex(out+pos, 1, 0, 0, op1.reg->idx>=8);
                    pos += n2;
                    out[pos++] = 0xC7;
                    pos += encode_modrm_rr(0, op1.reg->idx, out+pos);
                    uint32_t imm = (uint32_t)op2.imm;
                    out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
                    out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
                } else {
                    /* Full 64-bit immediate */
                    uint64_t imm = (uint64_t)op2.imm;
                    out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
                    out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
                    out[pos++]=(imm>>32)&0xFF; out[pos++]=(imm>>40)&0xFF;
                    out[pos++]=(imm>>48)&0xFF; out[pos++]=(imm>>56)&0xFF;
                }
            }
            else if (bits == 32) {
                int n = emit_rex(out+pos, 0, 0, 0, op1.reg->idx>=8);
                pos += n;
                out[pos++] = (uint8_t)(0xB8 | (op1.reg->idx & 7));
                uint32_t imm = (uint32_t)op2.imm;
                out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
                out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
            }
            else if (bits == 16) {
                out[pos++] = 0x66;
                int n = emit_rex(out+pos, 0, 0, 0, op1.reg->idx>=8);
                pos += n;
                out[pos++] = (uint8_t)(0xB8 | (op1.reg->idx & 7));
                uint16_t imm = (uint16_t)op2.imm;
                out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
            }
            else {
                int n = emit_rex(out+pos, 0, 0, 0, op1.reg->idx>=8);
                pos += n;
                out[pos++] = (uint8_t)(0xB0 | (op1.reg->idx & 7));
                out[pos++] = (uint8_t)op2.imm;
            }
        }
        else if (op1.type == OT_REG && op2.type == OT_MEM) {
            int bits = op1.reg->bits;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            int base_hi = (op2.base && op2.base->idx >= 8) ? 1 : 0;
            int idx_hi = (op2.index && op2.index->idx >= 8) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, op1.reg->idx>=8, idx_hi, base_hi);
            pos += n;
            out[pos++] = (uint8_t)(0x8A | (w ? 1 : 0));
            pos += encode_modrm_mem(&op2, op1.reg->idx, out+pos);
        }
        else if (op1.type == OT_MEM && op2.type == OT_REG) {
            int bits = op2.reg->bits;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            int base_hi = (op1.base && op1.base->idx >= 8) ? 1 : 0;
            int idx_hi = (op1.index && op1.index->idx >= 8) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, op2.reg->idx>=8, idx_hi, base_hi);
            pos += n;
            out[pos++] = (uint8_t)(0x88 | (w ? 1 : 0));
            pos += encode_modrm_mem(&op1, op2.reg->idx, out+pos);
        }
        else if (op1.type == OT_MEM && op2.type == OT_IMM) {
            int bits = op1.mem_size;
            if (!bits) return -1;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            int base_hi = (op1.base && op1.base->idx >= 8) ? 1 : 0;
            int idx_hi = (op1.index && op1.index->idx >= 8) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, 0, idx_hi, base_hi);
            pos += n;
            out[pos++] = (uint8_t)(0xC6 | (w ? 1 : 0));
            pos += encode_modrm_mem(&op1, 0, out+pos);
            if (!w) {
                out[pos++] = (uint8_t)op2.imm;
            } else {
                uint32_t imm = (uint32_t)(int32_t)op2.imm;
                out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
                out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
            }
        }
        else return -1;
        return pos;
    }

    /* ---- LEA ---- */
    if (strcmp(mnem, "LEA") == 0) {
        if (op1.type != OT_REG || op2.type != OT_MEM) return -1;
        int bits = op1.reg->bits;
        int rexw = (bits == 64) ? 1 : 0;
        int base_hi = (op2.base && op2.base->idx >= 8) ? 1 : 0;
        int idx_hi = (op2.index && op2.index->idx >= 8) ? 1 : 0;
        if (bits == 16) out[pos++] = 0x66;
        int n = emit_rex(out+pos, rexw, op1.reg->idx>=8, idx_hi, base_hi);
        pos += n;
        out[pos++] = 0x8D;
        pos += encode_modrm_mem(&op2, op1.reg->idx, out+pos);
        return pos;
    }

    /* ---- PUSH ---- */
    if (strcmp(mnem, "PUSH") == 0) {
        if (op1.type == OT_REG) {
            if (op1.reg->bits == 16) out[pos++] = 0x66;
            if (op1.reg->idx >= 8) out[pos++] = (uint8_t)(0x41);
            out[pos++] = (uint8_t)(0x50 | (op1.reg->idx & 7));
        } else if (op1.type == OT_IMM) {
            if (op1.imm >= -128 && op1.imm <= 127) {
                out[pos++] = 0x6A;
                out[pos++] = (uint8_t)(int8_t)op1.imm;
            } else {
                out[pos++] = 0x68;
                uint32_t imm = (uint32_t)(int32_t)op1.imm;
                out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
                out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
            }
        } else return -1;
        return pos;
    }

    /* ---- POP ---- */
    if (strcmp(mnem, "POP") == 0) {
        if (op1.type != OT_REG) return -1;
        if (op1.reg->bits == 16) out[pos++] = 0x66;
        if (op1.reg->idx >= 8) out[pos++] = (uint8_t)(0x41);
        out[pos++] = (uint8_t)(0x58 | (op1.reg->idx & 7));
        return pos;
    }

    /* ---- TEST ---- */
    if (strcmp(mnem, "TEST") == 0) {
        if (op1.type == OT_REG && op2.type == OT_REG) {
            int bits = op1.reg->bits;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, op2.reg->idx>=8, 0, op1.reg->idx>=8);
            pos += n;
            out[pos++] = (uint8_t)(0x84 | (w ? 1 : 0));
            pos += encode_modrm_rr(op2.reg->idx, op1.reg->idx, out+pos);
        }
        else if (op1.type == OT_REG && op2.type == OT_IMM) {
            int bits = op1.reg->bits;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            if (op1.reg->idx == 0) {
                int n = emit_rex(out+pos, rexw, 0, 0, 0);
                pos += n;
                out[pos++] = (uint8_t)(0xA8 | (w ? 1 : 0));
            } else {
                int n = emit_rex(out+pos, rexw, 0, 0, op1.reg->idx>=8);
                pos += n;
                out[pos++] = (uint8_t)(0xF6 | (w ? 1 : 0));
                pos += encode_modrm_rr(0, op1.reg->idx, out+pos);
            }
            if (!w) out[pos++] = (uint8_t)op2.imm;
            else {
                uint32_t imm = (uint32_t)(int32_t)op2.imm;
                out[pos++]=imm&0xFF; out[pos++]=(imm>>8)&0xFF;
                out[pos++]=(imm>>16)&0xFF; out[pos++]=(imm>>24)&0xFF;
            }
        }
        else return -1;
        return pos;
    }

    /* ---- NOT / NEG / MUL / IMUL / DIV / IDIV / INC / DEC ---- */
    {
        static const struct { const char *name; int grp; int op_base; } unary[] = {
            {"NOT",  2, 0xF6}, {"NEG",  3, 0xF6},
            {"MUL",  4, 0xF6}, {"IMUL", 5, 0xF6},
            {"DIV",  6, 0xF6}, {"IDIV", 7, 0xF6},
            {"INC",  0, 0xFE}, {"DEC",  1, 0xFE},
            {NULL, 0, 0}
        };
        for (int i = 0; unary[i].name; i++) {
            if (strcmp(mnem, unary[i].name) == 0 && op2.type == OT_NONE) {
                if (op1.type == OT_REG) {
                    int bits = op1.reg->bits;
                    int w = (bits != 8) ? 1 : 0;
                    int rexw = (bits == 64) ? 1 : 0;
                    if (bits == 16) out[pos++] = 0x66;
                    int n = emit_rex(out+pos, rexw, 0, 0, op1.reg->idx>=8);
                    pos += n;
                    out[pos++] = (uint8_t)(unary[i].op_base | (w ? 1 : 0));
                    pos += encode_modrm_rr(unary[i].grp, op1.reg->idx, out+pos);
                    return pos;
                }
                return -1;
            }
        }
        /* IMUL with 2 operands (reg, r/m) */
        if (strcmp(mnem, "IMUL") == 0 && op1.type == OT_REG && op2.type == OT_REG) {
            int bits = op1.reg->bits;
            int rexw = (bits == 64) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, op1.reg->idx>=8, 0, op2.reg->idx>=8);
            pos += n;
            out[pos++] = 0x0F;
            out[pos++] = 0xAF;
            pos += encode_modrm_rr(op1.reg->idx, op2.reg->idx, out+pos);
            return pos;
        }
    }

    /* ---- Shift/Rotate: SHL SHR SAR SAL ROL ROR RCL RCR ---- */
    {
        static const struct { const char *name; int grp; } shifts[] = {
            {"ROL",0},{"ROR",1},{"RCL",2},{"RCR",3},
            {"SHL",4},{"SHR",5},{"SAL",6},{"SAR",7},{NULL,0}
        };
        for (int i = 0; shifts[i].name; i++) {
            if (strcmp(mnem, shifts[i].name) != 0) continue;
            if (op1.type != OT_REG) return -1;
            int bits = op1.reg->bits;
            int w = (bits != 8) ? 1 : 0;
            int rexw = (bits == 64) ? 1 : 0;
            if (bits == 16) out[pos++] = 0x66;
            int n = emit_rex(out+pos, rexw, 0, 0, op1.reg->idx>=8);
            pos += n;
            if (op2.type == OT_IMM && op2.imm == 1) {
                out[pos++] = (uint8_t)(0xD0 | (w ? 1 : 0));
                pos += encode_modrm_rr(shifts[i].grp, op1.reg->idx, out+pos);
            } else if (op2.type == OT_REG && op2.reg->idx == 1 && op2.reg->bits == 8) {
                /* CL */
                out[pos++] = (uint8_t)(0xD2 | (w ? 1 : 0));
                pos += encode_modrm_rr(shifts[i].grp, op1.reg->idx, out+pos);
            } else if (op2.type == OT_IMM) {
                out[pos++] = (uint8_t)(0xC0 | (w ? 1 : 0));
                pos += encode_modrm_rr(shifts[i].grp, op1.reg->idx, out+pos);
                out[pos++] = (uint8_t)op2.imm;
            } else return -1;
            return pos;
        }
    }

    /* ---- XCHG ---- */
    if (strcmp(mnem, "XCHG") == 0) {
        if (op1.type == OT_REG && op2.type == OT_REG) {
            int bits = op1.reg->bits;
            int rexw = (bits == 64) ? 1 : 0;
            /* Short form for xAX */
            if ((op1.reg->idx == 0 || op2.reg->idx == 0) && bits >= 32) {
                int other = op1.reg->idx == 0 ? op2.reg->idx : op1.reg->idx;
                if (bits == 16) out[pos++] = 0x66;
                int n = emit_rex(out+pos, rexw, 0, 0, other>=8);
                pos += n;
                out[pos++] = (uint8_t)(0x90 | (other & 7));
            } else {
                int w = (bits != 8) ? 1 : 0;
                if (bits == 16) out[pos++] = 0x66;
                int n = emit_rex(out+pos, rexw, op1.reg->idx>=8, 0, op2.reg->idx>=8);
                pos += n;
                out[pos++] = (uint8_t)(0x86 | (w ? 1 : 0));
                pos += encode_modrm_rr(op1.reg->idx, op2.reg->idx, out+pos);
            }
            return pos;
        }
        return -1;
    }

    /* ---- JMP ---- */
    if (strcmp(mnem, "JMP") == 0) {
        if (op1.type == OT_IMM) {
            int64_t rel = op1.imm - (int64_t)(addr + 2);
            if (rel >= -128 && rel <= 127) {
                out[pos++] = 0xEB;
                out[pos++] = (uint8_t)(int8_t)rel;
            } else {
                rel = op1.imm - (int64_t)(addr + 5);
                out[pos++] = 0xE9;
                uint32_t r = (uint32_t)(int32_t)rel;
                out[pos++]=r&0xFF; out[pos++]=(r>>8)&0xFF;
                out[pos++]=(r>>16)&0xFF; out[pos++]=(r>>24)&0xFF;
            }
        } else if (op1.type == OT_REG) {
            int n = emit_rex(out+pos, 0, 0, 0, op1.reg->idx>=8);
            pos += n;
            out[pos++] = 0xFF;
            pos += encode_modrm_rr(4, op1.reg->idx, out+pos);
        } else return -1;
        return pos;
    }

    /* ---- CALL ---- */
    if (strcmp(mnem, "CALL") == 0) {
        if (op1.type == OT_IMM) {
            int64_t rel = op1.imm - (int64_t)(addr + 5);
            out[pos++] = 0xE8;
            uint32_t r = (uint32_t)(int32_t)rel;
            out[pos++]=r&0xFF; out[pos++]=(r>>8)&0xFF;
            out[pos++]=(r>>16)&0xFF; out[pos++]=(r>>24)&0xFF;
        } else if (op1.type == OT_REG) {
            int n = emit_rex(out+pos, 0, 0, 0, op1.reg->idx>=8);
            pos += n;
            out[pos++] = 0xFF;
            pos += encode_modrm_rr(2, op1.reg->idx, out+pos);
        } else return -1;
        return pos;
    }

    /* ---- Jcc ---- */
    {
        static const char *ccs[] = {
            "JO","JNO","JB","JNB","JZ","JNZ","JBE","JA",
            "JS","JNS","JPE","JPO","JL","JGE","JLE","JG",
            /* aliases */
            "JC","JNC","JE","JNE","JAE","JNAE","JNA","JNBE",
            NULL
        };
        static const int cc_map[] = {
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
            2,3,4,5,3,2,6,7
        };
        for (int i = 0; ccs[i]; i++) {
            if (strcmp(mnem, ccs[i]) == 0) {
                if (op1.type != OT_IMM) return -1;
                int cc = cc_map[i];
                int64_t rel = op1.imm - (int64_t)(addr + 2);
                if (rel >= -128 && rel <= 127) {
                    out[pos++] = (uint8_t)(0x70 | cc);
                    out[pos++] = (uint8_t)(int8_t)rel;
                } else {
                    rel = op1.imm - (int64_t)(addr + 6);
                    out[pos++] = 0x0F;
                    out[pos++] = (uint8_t)(0x80 | cc);
                    uint32_t r = (uint32_t)(int32_t)rel;
                    out[pos++]=r&0xFF; out[pos++]=(r>>8)&0xFF;
                    out[pos++]=(r>>16)&0xFF; out[pos++]=(r>>24)&0xFF;
                }
                return pos;
            }
        }
    }

    /* ---- Simple no-operand instructions ---- */
    if (strcmp(mnem, "RET") == 0)     { out[pos++] = 0xC3; return pos; }
    if (strcmp(mnem, "NOP") == 0)     { out[pos++] = 0x90; return pos; }
    if (strcmp(mnem, "SYSCALL") == 0) { out[pos++] = 0x0F; out[pos++] = 0x05; return pos; }
    if (strcmp(mnem, "INT3") == 0)    { out[pos++] = 0xCC; return pos; }
    if (strcmp(mnem, "LEAVE") == 0)   { out[pos++] = 0xC9; return pos; }
    if (strcmp(mnem, "CLC") == 0)     { out[pos++] = 0xF8; return pos; }
    if (strcmp(mnem, "STC") == 0)     { out[pos++] = 0xF9; return pos; }
    if (strcmp(mnem, "CLI") == 0)     { out[pos++] = 0xFA; return pos; }
    if (strcmp(mnem, "STI") == 0)     { out[pos++] = 0xFB; return pos; }
    if (strcmp(mnem, "CLD") == 0)     { out[pos++] = 0xFC; return pos; }
    if (strcmp(mnem, "STD") == 0)     { out[pos++] = 0xFD; return pos; }
    if (strcmp(mnem, "CMC") == 0)     { out[pos++] = 0xF5; return pos; }
    if (strcmp(mnem, "HLT") == 0)     { out[pos++] = 0xF4; return pos; }
    if (strcmp(mnem, "CDQE") == 0)    { out[pos++] = 0x48; out[pos++] = 0x98; return pos; }
    if (strcmp(mnem, "CDQ") == 0)     { out[pos++] = 0x99; return pos; }
    if (strcmp(mnem, "CQO") == 0)     { out[pos++] = 0x48; out[pos++] = 0x99; return pos; }
    if (strcmp(mnem, "CPUID") == 0)   { out[pos++] = 0x0F; out[pos++] = 0xA2; return pos; }
    if (strcmp(mnem, "RDTSC") == 0)   { out[pos++] = 0x0F; out[pos++] = 0x31; return pos; }
    if (strcmp(mnem, "PAUSE") == 0)   { out[pos++] = 0xF3; out[pos++] = 0x90; return pos; }

    /* ---- INT n ---- */
    if (strcmp(mnem, "INT") == 0) {
        if (op1.type != OT_IMM) return -1;
        if (op1.imm == 3) { out[pos++] = 0xCC; }
        else { out[pos++] = 0xCD; out[pos++] = (uint8_t)op1.imm; }
        return pos;
    }

    /* ---- MOVSXD ---- */
    if (strcmp(mnem, "MOVSXD") == 0) {
        if (op1.type != OT_REG || op2.type != OT_REG) return -1;
        int n = emit_rex(out+pos, 1, op1.reg->idx>=8, 0, op2.reg->idx>=8);
        pos += n;
        out[pos++] = 0x63;
        pos += encode_modrm_rr(op1.reg->idx, op2.reg->idx, out+pos);
        return pos;
    }

    /* ---- MOVZX / MOVSX ---- */
    if (strcmp(mnem, "MOVZX") == 0 || strcmp(mnem, "MOVSX") == 0) {
        if (op1.type != OT_REG || op2.type != OT_REG) return -1;
        int dbits = op1.reg->bits;
        int sbits = op2.reg->bits;
        int rexw = (dbits == 64) ? 1 : 0;
        if (dbits == 16) out[pos++] = 0x66;
        int n = emit_rex(out+pos, rexw, op1.reg->idx>=8, 0, op2.reg->idx>=8);
        pos += n;
        out[pos++] = 0x0F;
        int is_sx = (mnem[3] == 'S');
        if (sbits == 8)
            out[pos++] = (uint8_t)(is_sx ? 0xBE : 0xB6);
        else if (sbits == 16)
            out[pos++] = (uint8_t)(is_sx ? 0xBF : 0xB7);
        else return -1;
        pos += encode_modrm_rr(op1.reg->idx, op2.reg->idx, out+pos);
        return pos;
    }

    /* ---- String instructions ---- */
    if (strcmp(mnem, "MOVSB") == 0)   { out[pos++] = 0xA4; return pos; }
    if (strcmp(mnem, "MOVSQ") == 0)   { out[pos++] = 0x48; out[pos++] = 0xA5; return pos; }
    if (strcmp(mnem, "MOVSD") == 0)   { out[pos++] = 0xA5; return pos; }
    if (strcmp(mnem, "STOSB") == 0)   { out[pos++] = 0xAA; return pos; }
    if (strcmp(mnem, "STOSQ") == 0)   { out[pos++] = 0x48; out[pos++] = 0xAB; return pos; }
    if (strcmp(mnem, "STOSD") == 0)   { out[pos++] = 0xAB; return pos; }
    if (strcmp(mnem, "LODSB") == 0)   { out[pos++] = 0xAC; return pos; }
    if (strcmp(mnem, "LODSQ") == 0)   { out[pos++] = 0x48; out[pos++] = 0xAD; return pos; }
    if (strcmp(mnem, "LODSD") == 0)   { out[pos++] = 0xAD; return pos; }
    if (strcmp(mnem, "CMPSB") == 0)   { out[pos++] = 0xA6; return pos; }
    if (strcmp(mnem, "SCASB") == 0)   { out[pos++] = 0xAE; return pos; }

    /* REP prefixed forms */
    if (strcmp(mnem, "REP") == 0) {
        out[pos++] = 0xF3;
        /* Parse the following instruction */
        p = skip_space(p);
        char inner[16]; mi = 0;
        while (*p && *p != ' ' && *p != '\t' && mi < 15)
            inner[mi++] = (char)toupper((unsigned char)*p++);
        inner[mi] = '\0';
        if (strcmp(inner, "MOVSB") == 0)      { out[pos++] = 0xA4; return pos; }
        if (strcmp(inner, "MOVSQ") == 0)      { out[pos++] = 0x48; out[pos++] = 0xA5; return pos; }
        if (strcmp(inner, "MOVSD") == 0)      { out[pos++] = 0xA5; return pos; }
        if (strcmp(inner, "STOSB") == 0)      { out[pos++] = 0xAA; return pos; }
        if (strcmp(inner, "STOSQ") == 0)      { out[pos++] = 0x48; out[pos++] = 0xAB; return pos; }
        if (strcmp(inner, "STOSD") == 0)      { out[pos++] = 0xAB; return pos; }
        return -1;
    }
    if (strcmp(mnem, "REPE") == 0 || strcmp(mnem, "REPZ") == 0) {
        out[pos++] = 0xF3;
        p = skip_space(p);
        char inner[16]; mi = 0;
        while (*p && *p != ' ' && *p != '\t' && mi < 15)
            inner[mi++] = (char)toupper((unsigned char)*p++);
        inner[mi] = '\0';
        if (strcmp(inner, "CMPSB") == 0) { out[pos++] = 0xA6; return pos; }
        if (strcmp(inner, "SCASB") == 0) { out[pos++] = 0xAE; return pos; }
        return -1;
    }
    if (strcmp(mnem, "REPNE") == 0 || strcmp(mnem, "REPNZ") == 0) {
        out[pos++] = 0xF2;
        p = skip_space(p);
        char inner[16]; mi = 0;
        while (*p && *p != ' ' && *p != '\t' && mi < 15)
            inner[mi++] = (char)toupper((unsigned char)*p++);
        inner[mi] = '\0';
        if (strcmp(inner, "CMPSB") == 0) { out[pos++] = 0xA6; return pos; }
        if (strcmp(inner, "SCASB") == 0) { out[pos++] = 0xAE; return pos; }
        return -1;
    }

    return -1;  /* unknown mnemonic */
}

/* ------------------------------------------------------------------ */
/* A command                                                          */
/* ------------------------------------------------------------------ */

void cmd_assemble(const char *args)
{
    const char *p = skip_space(args);
    uint64_t addr;

    if (isxdigit((unsigned char)*p)) {
        if (!parse_hex(&p, &addr)) { printf("Error\n"); return; }
    } else {
        addr = g.cur_asm;
    }

    char line[INPUT_MAX];
    for (;;) {
        printf("%016llX ", (unsigned long long)addr);
        fflush(stdout);

        if (!fgets(line, sizeof line, stdin)) break;
        size_t len = strlen(line);
        if (len && line[len-1] == '\n') line[len-1] = '\0';

        /* Empty line: exit assemble mode */
        const char *lp = skip_space(line);
        if (*lp == '\0') break;

        uint8_t code[15];
        int n = asm_one(lp, addr, code, sizeof code);
        if (n < 0) {
            printf("Error\n");
            continue;
        }

        if (dbg_write(addr, code, (size_t)n) != 0) {
            printf("Error writing\n");
            continue;
        }

        addr += (uint64_t)n;
    }

    g.cur_asm = addr;
}
