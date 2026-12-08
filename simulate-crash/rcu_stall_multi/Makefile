# Makefile for RCU Stall Multi-Scenario Simulator kernel module
# Build:  make            (cross build: make KERNEL_DIR=/usr/src/kernels/<version>)
# Clean:  make clean
# Load:   make load ARGS="readers=3 nest=2"   (WARNING: triggers a real stall)

KERNEL_DIR ?= /lib/modules/$(shell uname -r)/build

MODULE := rcu_stall_multi
obj-m += $(MODULE).o

# Keep debug info (-g) so crash can map addresses to file:line.
# Do NOT use -O0: the kernel only supports -O2/-Os. The thread functions are
# passed to kthread_create() as function pointers, so they keep their own stack
# frames without -fno-inline; mark any other function that must appear in a
# backtrace with noinline instead.
ccflags-y := -g -DDEBUG

# insmod arguments, e.g.: make load ARGS="late_readers=2 first_cpu=0 cpu_stride=1"
ARGS ?=

# Verbose kbuild output (V=0 to silence)
V ?= 1

.PHONY: all clean vermagic load unload info status

all:
	$(MAKE) -C $(KERNEL_DIR) M=$(CURDIR) modules V=$(V)

clean:
	$(MAKE) -C $(KERNEL_DIR) M=$(CURDIR) clean V=$(V)

# vermagic must match the target kernel, e.g. 5.14.0-362.24.1.el9_3.x86_64
vermagic:
	@modinfo -F vermagic $(MODULE).ko

# WARNING: with kernel.panic_on_rcu_stall=1 this panics the test VM (kdump
# captures the vmcore). Test machines only! See README.md for prerequisites.
load:
	sudo insmod $(MODULE).ko $(ARGS)

# Stops the readers first (releasing the RCU read locks), so the grace period
# can finish and the GP waiter returns; rmmod may block for a few seconds.
unload:
	sudo rmmod $(MODULE)

info:
	modinfo $(MODULE).ko

status:
	@lsmod | grep $(MODULE) || echo "Module not loaded"
