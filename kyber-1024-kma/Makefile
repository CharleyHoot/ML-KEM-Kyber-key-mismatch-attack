CC ?= /usr/bin/gcc

DIR_BIN = bin
DIR_SRC = src
DIR_INC = include

SRCS = $(wildcard $(DIR_SRC)/*.c)
OBJS = $(patsubst $(DIR_SRC)/%.c,$(DIR_BIN)/%.o,$(SRCS))

CFLAGS = -Wall -Wextra -Wpedantic -I$(DIR_INC) -DKYBER_K=4

TARGET = $(DIR_BIN)/kyber-1024-kma

.PHONY : all clean test

all : $(TARGET)

$(TARGET) : $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(DIR_BIN)/%.o : $(DIR_SRC)/%.c
	$(CC) $(CFLAGS) -c $< -o $@ 

clean:
	rm -f $(OBJS) $(TARGET)

test:
	cd bin && ./kyber-1024-kma
