# Cross-compile from Linux:  make            (needs mingw-w64)
# On Windows with MSYS2:      make CC=gcc WINDRES=windres
CC      = x86_64-w64-mingw32-gcc
WINDRES = x86_64-w64-mingw32-windres
CFLAGS  = -Os -std=c11 -municode -mwindows -Wall -Wextra -Wno-unused-parameter \
          -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-ident
LDFLAGS = -s -Wl,--gc-sections -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va -static-libgcc
LIBS    = -liphlpapi -lcomctl32 -luxtheme -lgdi32 -luser32 -lshell32 -ladvapi32 -lntdll

netmon.exe: src/netmon.c netmon_res.o
	$(CC) $(CFLAGS) -o $@ src/netmon.c netmon_res.o $(LDFLAGS) $(LIBS)

netmon_res.o: src/netmon.rc src/netmon.manifest src/netmon.ico
	$(WINDRES) -O coff -I src -o $@ src/netmon.rc

clean:
	rm -f netmon.exe netmon_res.o
