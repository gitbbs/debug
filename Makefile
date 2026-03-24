CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -g -std=c11
LDFLAGS =
OBJS    = debug64.o mem.o regs.o disasm.o asm.o proc.o fileio.o

debug64: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

%.o: %.c debug64.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) debug64

.PHONY: clean
