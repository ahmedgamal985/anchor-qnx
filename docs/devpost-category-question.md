# Question to post on the QNX Global Hackathon discussion board

Post at: https://qnx.devpost.com/forum_topics (needs a Devpost login).
It does not name the device on purpose, so other entrants do not learn the idea.

---

**Title:** Does a driver built on the resource manager framework, without a DDK library, fit Low-level Software?

Hi QNX team,

Our Low-level Software entry is a new QNX OS 8.0 driver for a device class that the Driver
Development Kit has no library for. So the driver is built directly on the resource manager
framework (`resmgr_attach()`, `iofunc_*`) and `mmap_device_memory()`, rather than on a DDK
library such as libcan or the I2C/SPI frameworks. It runs on QNX 8.0 in QEMU against a device
that QEMU emulates.

The rules describe the category as "board support components or device drivers built with the
QNX Driver Development Kit". Does a driver built this way qualify for Low-level Software, or
would you prefer it entered in another category?

Thanks!
