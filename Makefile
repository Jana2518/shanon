CC      ?= gcc
SRC     ?= detector.c
CFLAGS  = -std=c11 -I. -D_DEFAULT_SOURCE -Wall -Wextra -g -O1 \
          -fsanitize=address,undefined -fno-omit-frame-pointer
LDLIBS  = -lm

test: tests/test_detector
	timeout 60 ./tests/test_detector

tests/test_detector: tests/test_detector.c $(SRC) detector.h
	$(CC) $(CFLAGS) -o $@ tests/test_detector.c $(SRC) $(LDLIBS)

clean:
	rm -f tests/test_detector

.PHONY: test clean
