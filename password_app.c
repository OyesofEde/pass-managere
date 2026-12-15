/* password_app.c - Windows GUI for the password manager.
 * Reads and writes the same vault.dat format as password.c. */

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <sodium.h>

#define FIELD_LENGTH 64
#define MASTER_PASSWORD_LENGTH 128
#define MAGIC_LENGTH 8

#define VAULT_FILE "vault.dat"
#define VAULT_FILE_W L"vault.dat"
#define PLAINTEXT_FILE "vault.txt"

enum
{
    IDC_MASTER_LABEL = 1001,
    IDC_MASTER_EDIT,
    IDC_CONFIRM_LABEL,
    IDC_CONFIRM_EDIT,
    IDC_UNLOCK_BTN,
    IDC_STATUS,
    IDC_LIST,
    IDC_SITE_LABEL,
    IDC_SITE_EDIT,
    IDC_USER_LABEL,
    IDC_USER_EDIT,
    IDC_PASS_LABEL,
    IDC_PASS_EDIT,
    IDC_ADD_BTN,
    IDC_DEL_BTN,
    IDC_SAVE_BTN
};

typedef struct entry
{
    char site[FIELD_LENGTH];
    char username[FIELD_LENGTH];
    char password[FIELD_LENGTH];
} Entry;

typedef struct vault
{
    Entry *items;
    size_t count;
    size_t capacity;
} Vault;

static const char VAULT_MAGIC[MAGIC_LENGTH] = "VAULT01";

static Vault g_vault;
static unsigned char g_salt[crypto_pwhash_SALTBYTES];
static unsigned char g_key[crypto_secretbox_KEYBYTES];
static int g_unlocked;
static int g_create_mode;
static int g_dpi = 96;

static HWND g_hwnd;
static HWND g_edit_master, g_lbl_master, g_btn_unlock;
static HWND g_edit_confirm, g_lbl_confirm;
static HWND g_status;
static HWND g_list;
static HWND g_edit_site, g_edit_user, g_edit_pw;
static HWND g_lbl_site, g_lbl_user, g_lbl_pw;
static HWND g_btn_add, g_btn_del, g_btn_save;
static HFONT g_font;

#define S(x) MulDiv((x), g_dpi, 96)

/* ---------- vault ---------- */

static int vault_init(Vault *v)
{
    v->count = 0;
    v->capacity = 4;
    v->items = malloc(v->capacity * sizeof(Entry));
    return v->items == NULL ? -1 : 0;
}

static void vault_free(Vault *v)
{
    free(v->items);
    v->items = NULL;
    v->count = 0;
    v->capacity = 0;
}

static int vault_add(Vault *v, const Entry *e)
{
    if (v->count == v->capacity)
    {
        size_t new_capacity = v->capacity ? v->capacity * 2 : 4;
        Entry *tmp = realloc(v->items, new_capacity * sizeof(Entry));
        if (tmp == NULL)
            return -1;
        v->items = tmp;
        v->capacity = new_capacity;
    }
    v->items[v->count] = *e;
    v->count++;
    return 0;
}

static void trim(char *s)
{
    char *start = s;
    while (*start != '\0' && isspace((unsigned char)*start))
        start++;

    char *end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1]))
        end--;

    memmove(s, start, (size_t)(end - start));
    s[end - start] = '\0';
}

static int derive_key(const unsigned char salt[crypto_pwhash_SALTBYTES],
                      unsigned char out_key[crypto_secretbox_KEYBYTES],
                      const char *password)
{
    return crypto_pwhash(out_key,
                         crypto_secretbox_KEYBYTES,
                         password,
                         strlen(password),
                         salt,
                         crypto_pwhash_OPSLIMIT_INTERACTIVE,
                         crypto_pwhash_MEMLIMIT_INTERACTIVE,
                         crypto_pwhash_ALG_DEFAULT) == 0 ? 0 : -1;
}

/* 1 = loaded, 0 = no vault file, -1 = read/format error, -2 = wrong password */
static int vault_open(Vault *v, const char *path, const char *password,
                      unsigned char salt[crypto_pwhash_SALTBYTES],
                      unsigned char key[crypto_secretbox_KEYBYTES])
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL)
        return errno == ENOENT ? 0 : -1;

    char magic[MAGIC_LENGTH];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned long long cipher_len = 0;

    if (fread(magic, 1, sizeof magic, fp) != sizeof magic
        || fread(salt, 1, crypto_pwhash_SALTBYTES, fp) != crypto_pwhash_SALTBYTES
        || fread(nonce, 1, sizeof nonce, fp) != sizeof nonce
        || fread(&cipher_len, sizeof cipher_len, 1, fp) != 1
        || memcmp(magic, VAULT_MAGIC, MAGIC_LENGTH) != 0
        || cipher_len <= crypto_secretbox_MACBYTES
        || cipher_len > (unsigned long long)SIZE_MAX)
    {
        fclose(fp);
        return -1;
    }

    size_t plain_len = (size_t)cipher_len - crypto_secretbox_MACBYTES;
    unsigned char *cipher = malloc((size_t)cipher_len);
    unsigned char *plain = malloc(plain_len);
    int result = -1;

    if (cipher == NULL || plain == NULL)
        goto done;

    if (fread(cipher, 1, (size_t)cipher_len, fp) != (size_t)cipher_len)
        goto done;
    fclose(fp);
    fp = NULL;

    if (derive_key(salt, key, password) != 0)
        goto done;

    if (crypto_secretbox_open_easy(plain, cipher, cipher_len, nonce, key) != 0)
    {
        result = -2;
        goto done;
    }

    if (plain_len < sizeof(uint64_t))
        goto done;

    uint64_t count;
    memcpy(&count, plain, sizeof count);

    if (count > (plain_len - sizeof count) / sizeof(Entry)
        || plain_len != sizeof count + (size_t)count * sizeof(Entry))
        goto done;

    for (uint64_t i = 0; i < count; i++)
    {
        Entry e;
        memcpy(&e, plain + sizeof count + i * sizeof(Entry), sizeof e);
        if (vault_add(v, &e) != 0)
            goto done;
    }

    result = 1;

done:
    if (fp != NULL)
        fclose(fp);
    if (plain != NULL)
    {
        sodium_memzero(plain, plain_len);
        free(plain);
    }
    free(cipher);
    return result;
}

static int vault_save(const char *path,
                      const unsigned char salt[crypto_pwhash_SALTBYTES],
                      const unsigned char key[crypto_secretbox_KEYBYTES])
{
    if (g_vault.count > (SIZE_MAX - sizeof(uint64_t)) / sizeof(Entry))
        return -1;

    size_t plain_len = sizeof(uint64_t) + g_vault.count * sizeof(Entry);
    size_t cipher_len = plain_len + crypto_secretbox_MACBYTES;
    unsigned long long stored_len = (unsigned long long)cipher_len;

    unsigned char *plain = malloc(plain_len);
    unsigned char *cipher = malloc(cipher_len);
    if (plain == NULL || cipher == NULL)
    {
        free(plain);
        free(cipher);
        return -1;
    }

    uint64_t count = (uint64_t)g_vault.count;
    memcpy(plain, &count, sizeof count);
    if (g_vault.count > 0)
        memcpy(plain + sizeof count, g_vault.items, g_vault.count * sizeof(Entry));

    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);
    crypto_secretbox_easy(cipher, plain, plain_len, nonce, key);
    sodium_memzero(plain, plain_len);
    free(plain);

    FILE *fp = fopen(path, "wb");
    if (fp == NULL)
    {
        free(cipher);
        return -1;
    }

    int ok = fwrite(VAULT_MAGIC, 1, MAGIC_LENGTH, fp) == MAGIC_LENGTH
          && fwrite(salt, 1, crypto_pwhash_SALTBYTES, fp) == crypto_pwhash_SALTBYTES
          && fwrite(nonce, 1, sizeof nonce, fp) == sizeof nonce
          && fwrite(&stored_len, sizeof stored_len, 1, fp) == 1
          && fwrite(cipher, 1, cipher_len, fp) == cipher_len;

    if (fclose(fp) != 0)
        ok = 0;

    free(cipher);
    return ok ? 0 : -1;
}

static int vault_import_plaintext(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (fp == NULL)
        return 0;

    char line[3 * FIELD_LENGTH + 8];
    int imported = 0;

    while (fgets(line, sizeof line, fp) != NULL)
    {
        Entry e;
        memset(&e, 0, sizeof e);

        if (sscanf(line, "%63[^|]|%63[^|]|%63[^\r\n]", e.site, e.username, e.password) != 3)
            continue;

        trim(e.site);
        trim(e.username);
        trim(e.password);

        if (e.site[0] == '\0')
            continue;

        if (vault_add(&g_vault, &e) == 0)
            imported++;
    }

    fclose(fp);
    return imported;
}

/* ---------- text helpers ---------- */

static void wide_to_utf8(const wchar_t *in, char *out, size_t out_size)
{
    if (out_size == 0)
        return;
    if (WideCharToMultiByte(CP_UTF8, 0, in, -1, out, (int)out_size, NULL, NULL) <= 0)
        out[0] = '\0';
    out[out_size - 1] = '\0';
}

static void utf8_to_wide(const char *in, wchar_t *out, size_t out_size)
{
    if (out_size == 0)
        return;
    if (MultiByteToWideChar(CP_UTF8, 0, in, -1, out, (int)out_size) <= 0)
        out[0] = L'\0';
    out[out_size - 1] = L'\0';
}

static void get_edit_utf8(HWND edit, char *out, size_t out_size)
{
    wchar_t w[512];
    GetWindowTextW(edit, w, 512);
    wide_to_utf8(w, out, out_size);
}

static void set_status(const wchar_t *text)
{
    SetWindowTextW(g_status, text);
}

/* ---------- UI ---------- */

static HWND mk_ctl(HWND parent, const wchar_t *classname, const wchar_t *text,
                   DWORD style, int x, int y, int w, int h, int id)
{
    HWND ctl = CreateWindowExW(0, classname, text,
                               WS_CHILD | WS_VISIBLE | style,
                               S(x), S(y), S(w), S(h),
                               parent, (HMENU)(INT_PTR)id,
                               GetModuleHandleW(NULL), NULL);
    if (ctl != NULL && g_font != NULL)
        SendMessageW(ctl, WM_SETFONT, (WPARAM)g_font, TRUE);
    return ctl;
}

static void refresh_list(void)
{
    ListView_DeleteAllItems(g_list);

    for (size_t i = 0; i < g_vault.count; i++)
    {
        wchar_t ws[128], wu[128], wp[128];
        utf8_to_wide(g_vault.items[i].site, ws, 128);
        utf8_to_wide(g_vault.items[i].username, wu, 128);
        utf8_to_wide(g_vault.items[i].password, wp, 128);

        LVITEMW item;
        memset(&item, 0, sizeof item);
        item.mask = LVIF_TEXT;
        item.iItem = (int)i;
        item.pszText = ws;
        ListView_InsertItem(g_list, &item);
        ListView_SetItemText(g_list, (int)i, 1, wu);
        ListView_SetItemText(g_list, (int)i, 2, wp);
    }
}

static void select_row(int index)
{
    if (index < 0 || (size_t)index >= g_vault.count)
        return;
    ListView_SetItemState(g_list, index,
                          LVIS_SELECTED | LVIS_FOCUSED,
                          LVIS_SELECTED | LVIS_FOCUSED);
    ListView_EnsureVisible(g_list, index, FALSE);
}

static void update_ui(void)
{
    int locked = !g_unlocked;

    ShowWindow(g_lbl_confirm, g_create_mode ? SW_SHOW : SW_HIDE);
    ShowWindow(g_edit_confirm, g_create_mode ? SW_SHOW : SW_HIDE);
    SetWindowTextW(g_btn_unlock, g_create_mode ? L"Create vault" : L"Unlock");

    EnableWindow(g_edit_master, locked);
    EnableWindow(g_edit_confirm, locked);
    EnableWindow(g_btn_unlock, locked);

    EnableWindow(g_list, !locked);
    EnableWindow(g_edit_site, !locked);
    EnableWindow(g_edit_user, !locked);
    EnableWindow(g_edit_pw, !locked);
    EnableWindow(g_btn_add, !locked);
    EnableWindow(g_btn_del, !locked);
    EnableWindow(g_btn_save, !locked);

    if (locked)
    {
        if (g_create_mode)
            set_status(L"First run: create a master password. Entries are encrypted in vault.dat.");
        else
            set_status(L"Enter your master password to unlock vault.dat.");
        SetFocus(g_edit_master);
    }
}

static void after_unlock(void)
{
    g_create_mode = 0;
    refresh_list();
    update_ui();
    set_status(g_vault.count == 0
                   ? L"Vault unlocked. No entries yet."
                   : L"Vault unlocked.");
    SetFocus(g_edit_site);
}

static void on_unlock(HWND hwnd)
{
    char password[MASTER_PASSWORD_LENGTH];
    get_edit_utf8(g_edit_master, password, sizeof password);

    if (password[0] == '\0')
    {
        set_status(L"Type a master password first.");
        SetFocus(g_edit_master);
        return;
    }

    if (g_create_mode)
    {
        char confirm[MASTER_PASSWORD_LENGTH];
        get_edit_utf8(g_edit_confirm, confirm, sizeof confirm);

        if (strcmp(password, confirm) != 0)
        {
            MessageBoxW(hwnd, L"The passwords do not match.", L"Password Manager", MB_ICONWARNING);
            return;
        }

        randombytes_buf(g_salt, sizeof g_salt);
        if (derive_key(g_salt, g_key, password) != 0)
        {
            MessageBoxW(hwnd, L"Could not derive the encryption key.", L"Password Manager", MB_ICONERROR);
            return;
        }

        g_unlocked = 1;
        int imported = vault_import_plaintext(PLAINTEXT_FILE);
        after_unlock();

        if (imported > 0)
            set_status(L"Vault created and unlocked. Imported entries from vault.txt.");
        else
            set_status(L"Vault created and unlocked.");

        sodium_memzero(password, sizeof password);
        return;
    }

    int result = vault_open(&g_vault, VAULT_FILE, password, g_salt, g_key);
    sodium_memzero(password, sizeof password);

    if (result == 1)
    {
        g_unlocked = 1;
        after_unlock();
    }
    else if (result == -2)
    {
        MessageBoxW(hwnd, L"Wrong master password.", L"Password Manager", MB_ICONWARNING);
        SendMessageW(g_edit_master, EM_SETSEL, 0, -1);
        SetFocus(g_edit_master);
    }
    else if (result == 0)
    {
        g_create_mode = 1;
        update_ui();
    }
    else
    {
        MessageBoxW(hwnd, L"Could not read vault.dat. It may be corrupted.", L"Password Manager", MB_ICONERROR);
    }
}

static void on_add(HWND hwnd)
{
    Entry e;
    memset(&e, 0, sizeof e);

    get_edit_utf8(g_edit_site, e.site, sizeof e.site);
    get_edit_utf8(g_edit_user, e.username, sizeof e.username);
    get_edit_utf8(g_edit_pw, e.password, sizeof e.password);

    trim(e.site);
    trim(e.username);
    trim(e.password);

    if (e.site[0] == '\0')
    {
        set_status(L"Site is required.");
        SetFocus(g_edit_site);
        return;
    }

    if (vault_add(&g_vault, &e) != 0)
    {
        MessageBoxW(hwnd, L"Could not add the entry (out of memory).", L"Password Manager", MB_ICONERROR);
        return;
    }

    refresh_list();
    select_row((int)g_vault.count - 1);

    SetWindowTextW(g_edit_site, L"");
    SetWindowTextW(g_edit_user, L"");
    SetWindowTextW(g_edit_pw, L"");
    SetFocus(g_edit_site);

    set_status(L"Entry added. Click Save (or just close) to write vault.dat.");
}

static void on_delete(HWND hwnd)
{
    int sel = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);

    if (sel < 0)
    {
        set_status(L"Select an entry in the list first.");
        return;
    }

    g_vault.count--;
    memmove(&g_vault.items[sel], &g_vault.items[sel + 1],
            (g_vault.count - (size_t)sel) * sizeof(Entry));

    refresh_list();
    select_row(sel < (int)g_vault.count ? sel : (int)g_vault.count - 1);
    SetFocus(g_list);

    set_status(L"Entry deleted. Click Save (or just close) to write vault.dat.");
    (void)hwnd;
}

static void on_save(HWND hwnd)
{
    if (vault_save(VAULT_FILE, g_salt, g_key) != 0)
        MessageBoxW(hwnd, L"Could not save vault.dat.", L"Password Manager", MB_ICONERROR);

    wchar_t msg[96];
    swprintf(msg, 96, L"Saved %llu entries to vault.dat.", (unsigned long long)g_vault.count);
    set_status(msg);
}

static void on_list_double_click(void)
{
    int sel = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (sel < 0 || (size_t)sel >= g_vault.count)
        return;

    wchar_t w[128];
    utf8_to_wide(g_vault.items[sel].site, w, 128);
    SetWindowTextW(g_edit_site, w);
    utf8_to_wide(g_vault.items[sel].username, w, 128);
    SetWindowTextW(g_edit_user, w);
    utf8_to_wide(g_vault.items[sel].password, w, 128);
    SetWindowTextW(g_edit_pw, w);
    SetFocus(g_edit_site);
}

static LRESULT CALLBACK EditSubclassProc(HWND h, UINT msg, WPARAM wp, LPARAM lp,
                                         UINT_PTR id, DWORD_PTR ref)
{
    (void)ref;

    if (msg == WM_KEYDOWN && wp == VK_RETURN)
    {
        if (id == IDC_MASTER_EDIT || id == IDC_CONFIRM_EDIT)
        {
            if (!g_unlocked)
                SendMessageW(g_hwnd, WM_COMMAND,
                             MAKEWPARAM(IDC_UNLOCK_BTN, BN_CLICKED), 0);
        }
        else if (g_unlocked)
        {
            SendMessageW(g_hwnd, WM_COMMAND,
                         MAKEWPARAM(IDC_ADD_BTN, BN_CLICKED), 0);
        }
        return 0;
    }

    return DefSubclassProc(h, msg, wp, lp);
}

static void create_ui(HWND hwnd)
{
    HDC dc = GetDC(NULL);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSX);
    ReleaseDC(NULL, dc);

    NONCLIENTMETRICSW ncm;
    ncm.cbSize = sizeof ncm;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0);
    g_font = CreateFontIndirectW(&ncm.lfMessageFont);

    g_lbl_master = mk_ctl(hwnd, L"STATIC", L"Master password:", SS_LEFT,
                          16, 18, 120, 24, IDC_MASTER_LABEL);
    g_edit_master = mk_ctl(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD | WS_TABSTOP,
                           140, 16, 220, 26, IDC_MASTER_EDIT);

    g_lbl_confirm = mk_ctl(hwnd, L"STATIC", L"Confirm:", SS_LEFT,
                           372, 18, 70, 24, IDC_CONFIRM_LABEL);
    g_edit_confirm = mk_ctl(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD | WS_TABSTOP,
                            448, 16, 160, 26, IDC_CONFIRM_EDIT);

    g_btn_unlock = mk_ctl(hwnd, L"BUTTON", L"Unlock", BS_PUSHBUTTON | WS_TABSTOP,
                          620, 15, 140, 28, IDC_UNLOCK_BTN);

    g_status = mk_ctl(hwnd, L"STATIC", L"", SS_LEFT,
                      16, 54, 748, 24, IDC_STATUS);

    g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                             WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | WS_TABSTOP,
                             S(16), S(84), S(748), S(270),
                             hwnd, (HMENU)(INT_PTR)IDC_LIST,
                             GetModuleHandleW(NULL), NULL);
    SendMessageW(g_list, WM_SETFONT, (WPARAM)g_font, TRUE);
    ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    LVCOLUMNW col;
    memset(&col, 0, sizeof col);
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.iSubItem = 0;
    col.cx = S(240);
    col.pszText = L"Site";
    ListView_InsertColumn(g_list, 0, &col);
    col.iSubItem = 1;
    col.pszText = L"Username";
    ListView_InsertColumn(g_list, 1, &col);
    col.iSubItem = 2;
    col.pszText = L"Password";
    ListView_InsertColumn(g_list, 2, &col);

    g_lbl_site = mk_ctl(hwnd, L"STATIC", L"Site:", SS_LEFT,
                        16, 370, 40, 22, IDC_SITE_LABEL);
    g_edit_site = mk_ctl(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP,
                         56, 366, 170, 26, IDC_SITE_EDIT);

    g_lbl_user = mk_ctl(hwnd, L"STATIC", L"Username:", SS_LEFT,
                        240, 370, 64, 22, IDC_USER_LABEL);
    g_edit_user = mk_ctl(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP,
                         308, 366, 180, 26, IDC_USER_EDIT);

    g_lbl_pw = mk_ctl(hwnd, L"STATIC", L"Password:", SS_LEFT,
                      500, 370, 56, 22, IDC_PASS_LABEL);
    g_edit_pw = mk_ctl(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP,
                       560, 366, 120, 26, IDC_PASS_EDIT);

    g_btn_add = mk_ctl(hwnd, L"BUTTON", L"Add", BS_PUSHBUTTON | WS_TABSTOP,
                       690, 365, 74, 28, IDC_ADD_BTN);

    g_btn_del = mk_ctl(hwnd, L"BUTTON", L"Delete selected", BS_PUSHBUTTON | WS_TABSTOP,
                       16, 402, 130, 28, IDC_DEL_BTN);
    g_btn_save = mk_ctl(hwnd, L"BUTTON", L"Save", BS_PUSHBUTTON | WS_TABSTOP,
                        156, 402, 110, 28, IDC_SAVE_BTN);

    SetWindowSubclass(g_edit_master, EditSubclassProc, IDC_MASTER_EDIT, 0);
    SetWindowSubclass(g_edit_confirm, EditSubclassProc, IDC_CONFIRM_EDIT, 0);
    SetWindowSubclass(g_edit_site, EditSubclassProc, IDC_SITE_EDIT, 0);
    SetWindowSubclass(g_edit_user, EditSubclassProc, IDC_USER_EDIT, 0);
    SetWindowSubclass(g_edit_pw, EditSubclassProc, IDC_PASS_EDIT, 0);

    g_create_mode = (GetFileAttributesW(VAULT_FILE_W) == INVALID_FILE_ATTRIBUTES);
    update_ui();
}

static void close_app(HWND hwnd)
{
    if (g_unlocked && vault_save(VAULT_FILE, g_salt, g_key) != 0)
        MessageBoxW(hwnd, L"Could not save vault.dat before closing.",
                    L"Password Manager", MB_ICONWARNING);
    DestroyWindow(hwnd);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_CREATE:
        create_ui(hwnd);
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wp))
        {
        case IDC_UNLOCK_BTN:
            on_unlock(hwnd);
            break;
        case IDC_ADD_BTN:
            if (g_unlocked)
                on_add(hwnd);
            break;
        case IDC_DEL_BTN:
            if (g_unlocked)
                on_delete(hwnd);
            break;
        case IDC_SAVE_BTN:
            if (g_unlocked)
                on_save(hwnd);
            break;
        }
        return 0;

    case WM_NOTIFY:
        if (((LPNMHDR)lp)->idFrom == IDC_LIST && ((LPNMHDR)lp)->code == NM_DBLCLK)
            on_list_double_click();
        return 0;

    case WM_CLOSE:
        close_app(hwnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrev, LPSTR cmd, int show)
{
    (void)hPrev;
    (void)cmd;

    SetProcessDPIAware();

    if (sodium_init() < 0)
    {
        MessageBoxW(NULL, L"libsodium failed to start.", L"Password Manager", MB_ICONERROR);
        return 1;
    }

    if (vault_init(&g_vault) != 0)
    {
        MessageBoxW(NULL, L"Out of memory.", L"Password Manager", MB_ICONERROR);
        return 1;
    }

    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"PasswordManagerWindow";

    if (!RegisterClassExW(&wc))
        return 1;

    g_dpi = 96;
    RECT r;
    r.left = 0;
    r.top = 0;
    r.right = 780;
    r.bottom = 450;
    AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0);

    g_hwnd = CreateWindowExW(0, wc.lpszClassName, L"Password Manager",
                             WS_OVERLAPPEDWINDOW,
                             CW_USEDEFAULT, CW_USEDEFAULT,
                             r.right - r.left, r.bottom - r.top,
                             NULL, NULL, hInstance, NULL);
    if (g_hwnd == NULL)
        return 1;

    ShowWindow(g_hwnd, show);
    UpdateWindow(g_hwnd);
    SetFocus(g_edit_master);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0)
    {
        if (!IsDialogMessageW(g_hwnd, &msg))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    vault_free(&g_vault);
    return (int)msg.wParam;
}
