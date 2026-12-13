CC := clang
CFLAGS := -std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -O2
SANFLAGS := -std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all

BUILD_DIR := build
BIN := $(BUILD_DIR)/macho-inspect
TEST_BIN := $(BUILD_DIR)/test_macho_inspect

.PHONY: all test clean

all: $(BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN): src/main.c src/macho_parser.c src/macho_parser.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ src/main.c src/macho_parser.c

$(TEST_BIN): tests/test_macho_inspect.c src/macho_parser.c src/macho_parser.h | $(BUILD_DIR)
	$(CC) $(SANFLAGS) -o $@ tests/test_macho_inspect.c src/macho_parser.c

test: $(BIN) $(TEST_BIN)
	./$(TEST_BIN)
	./$(BIN) /usr/bin/true

clean:
	rm -rf $(BUILD_DIR)
