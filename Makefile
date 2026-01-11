CC      := gcc
CFLAGS  := -Wall -Wextra -Werror -g -lm
LDFLAGS :=

TARGET  := myPing
SRC     := myPing.c
OBJ     := $(SRC:.c=.o)

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS)

%.o: %.c ass4.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(TARGET)

# Example: make run ADDR=8.8.8.8 LOOPS=5
run: $(TARGET)
	sudo ./$(TARGET) $(ADDR) $(LOOPS)
