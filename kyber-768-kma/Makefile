CC ?= /usr/bin/cc 

DIR_BIN = bin
DIR_INC = include
DIR_SRC = src

SRCS = $(wildcard $(DIR_SRC)/*.c)
OBJS = $(patsubst $(DIR_SRC)/%.c,$(DIR_BIN)/%.o,$(SRCS))

CFLAGS = -Wall -Wextra -Wpedantic -I$(DIR_INC) -DKYBER_K=3

TARGET = $(DIR_BIN)/kyber-768-kma

.PHONY : all clean test

all:$(TARGET)

$(TARGET):$(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(DIR_BIN)/%.o : $(DIR_SRC)/%.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

test:
	cd bin && ./kyber-768-kma


