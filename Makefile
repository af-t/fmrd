obj-m += src/fmrd.o
src/fmrd-y := src/fmrd_main.o src/hook_adb.o src/hook_devpts.o src/hook_getprio.o src/hook_tracer.o src/fuse_zwtfix.o

ccflags-y += -fno-stack-protector

KDIR ?= $(HOME)/kernel/android16-6.12-2025-09_r40
ARCH ?= arm64
LLVM ?= 1
LLVM_IAS ?= 1
KBUILD_MODPOST_WARN ?= 1

all modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) ARCH=$(ARCH) LLVM=$(LLVM) \
		LLVM_IAS=$(LLVM_IAS) KBUILD_MODPOST_WARN=$(KBUILD_MODPOST_WARN) \
		modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
