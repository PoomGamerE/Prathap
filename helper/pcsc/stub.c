/* Stands in for libpcsclite while linking, so that the Linux helper can be built on any
 * machine. At run time the program loads the system's own libpcsclite.so.1. */
int SCardEstablishContext(void) { return 0; }
int SCardReleaseContext(void) { return 0; }
int SCardListReaders(void) { return 0; }
int SCardConnect(void) { return 0; }
int SCardDisconnect(void) { return 0; }
int SCardBeginTransaction(void) { return 0; }
int SCardEndTransaction(void) { return 0; }
int SCardTransmit(void) { return 0; }

/* Copied into the program by the loader, so their size must be the real one. */
struct { unsigned long protocol, length; } g_rgSCardT0Pci, g_rgSCardT1Pci, g_rgSCardRawPci;
