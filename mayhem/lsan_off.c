/* Leak detection is not the bug class this integration fuzzes for (readline's read_history leaks by
   design); ASan's memory-error checks and UBSan stay fully active. */
int __lsan_is_turned_off(void) { return 1; }
