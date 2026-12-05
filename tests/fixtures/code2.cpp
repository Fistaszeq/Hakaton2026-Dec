// tests/fixtures/null_ptr_test.cpp
volatile int g_safe_box = 100;

int write_to_pointer(int* ptr, int new_value) {
    // Tutaj program wywali SIGSEGV (zapis pod adres 0x0 w RAX/RDI)
    *ptr = new_value;
    return *ptr;
}

int main() {
    int local_backup = 55;
    int* broken_ptr = nullptr;

    int result = write_to_pointer(broken_ptr, 999);

    if (result == 999) {
        return 0; // Sukces po naprawie wskaźnika w debuggerze
    }
    return local_backup;
}