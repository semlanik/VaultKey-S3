# Host-side unit tests (no ESP-IDF needed).
#   make -C firmware/test_host             all suites
#   make -C firmware/test_host run-NAME    only test_NAME.c
CFLAGS ?= -std=gnu11 -g -Wall -Wextra -Werror -fsanitize=address,undefined
SRC    := ../main/src
INC    := -I../main/include
BUILD  := ../build/test_host

SUITES := $(patsubst test_%.c,%,$(wildcard test_*.c))

# Sources under test, by suite name
SRCS_ccid_proto := $(SRC)/vk_ccid_proto.c
SRCS_ccid_wtx   := $(SRC)/vk_ccid_proto.c
SRCS_ccid_slot  := $(SRC)/vk_ccid_slot.c
SRCS_usb_reply  := $(SRC)/vk_usb_reply.c
SRCS_apdu_parse := $(SRC)/vk_apdu.c
SRCS_apdu_layer := $(SRC)/vk_apdu.c
SRCS_piv_util   := $(SRC)/vk_piv_util.c
SRCS_piv_objects := $(SRC)/vk_piv_objects.c
PIV_APP         := $(SRC)/vk_piv.c $(SRC)/vk_piv_objects.c piv_fake_ops.c
SRCS_piv_select := $(PIV_APP)
SRCS_piv_pin    := $(PIV_APP)
SRCS_piv_auth   := $(PIV_APP)
STORE           := $(SRC)/vk_piv_store.c $(SRC)/vk_piv_store_keys.c $(SRC)/vk_piv_store_job.c $(SRC)/vk_piv_util.c \
                   shim/shim.c shim/crypto_openssl.c
SRCS_store_pin     := $(STORE)
SRCS_store_keys    := $(STORE)
SRCS_store_session := $(STORE)
SRCS_store_card    := $(STORE)

HEADERS := $(wildcard ../main/include/*.h shim/*.h shim/freertos/*.h *.h)

test: $(addprefix run-,$(SUITES))

run-%: $(BUILD)/test_%
	$<

.SECONDEXPANSION:
# The store suites use the ESP-IDF shim, OpenSSL and their own scratch directory
$(BUILD)/test_store_%: test_store_%.c $$(SRCS_store_$$*) $(HEADERS)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Ishim $(INC) -I../main -I. -DVK_PIV_DIR='"$(BUILD)/vault_$*"' -o $@ $(filter %.c,$^) -lcrypto

$(BUILD)/test_%: test_%.c $$(SRCS_$$*) $(HEADERS)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INC) -I. -o $@ $(filter %.c,$^)

.PHONY: test
.SECONDARY:
