# Host-side unit tests (no ESP-IDF needed): make -C firmware/test_host
CFLAGS ?= -std=c11 -g -Wall -Wextra -Werror -fsanitize=address,undefined
BUILD  := ../build/test_host

test: $(BUILD)/test_ccid_proto
	$<

$(BUILD)/test_ccid_proto: test_ccid_proto.c ../main/src/vk_ccid_proto.c ../main/include/vk_ccid_proto.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -I../main/include -o $@ $(filter %.c,$^)

.PHONY: test
