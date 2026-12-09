CC = gcc
CFLAGS = -Wall -Wextra -Wpedantic -std=c11
LDFLAGS = -lyaml

SRC = main.c policy_parser.c policy_validator.c policy_free.c
OBJ = $(SRC:.c=.o)

launcher: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS)

%.o: %.c policy.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) launcher
