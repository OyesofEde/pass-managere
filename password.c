#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <sodium.h>

#define FIELD_LENGTH 64
#define MASTER_PASSWORD_LENGTH 64
#define MAGIC_LENGTH 8

#define VAULT_FILE "vault.dat"
#define PLAINTEXT_FILE "vault.txt"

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

int vault_init(Vault *v){
    v->count = 0;
    v->capacity = 4;
    v->items = malloc(v->capacity * sizeof(Entry));

    if (v->items == NULL){
        v->capacity = 0;
        fprintf(stderr, "mem allocation failed bruh %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

void vault_free(Vault *v){
    free(v->items);
    v->count = 0;
    v->capacity = 0;
    v->items = NULL;
}

int vault_add(Vault *v, const Entry *e){
    if  (v->count == v->capacity){
        size_t new_capacity = v->capacity ? v->capacity * 2 : 4;
        Entry *tmp = realloc(v->items, new_capacity * sizeof(Entry));
        if (tmp == NULL){
            fprintf(stderr, "could not grow the vault %s\n", strerror(errno));
            return -1;
        }
        v->items = tmp;
        v->capacity = new_capacity;
    }
    v->items[v->count] = *e ;
    v->count++ ;

    return 0;
}

void vault_print(const Vault *v){
    if (v->count == 0){
        printf("the vault is empty\n");
        return;
    }
    for (size_t i = 0; i < v->count; i++){
        printf("[%zu]   Site: %s   Username: %s   Pass: %s \n",
        i, v->items[i].site, v->items[i].username, v->items[i].password);
    }
}

int derive_key(const unsigned char salt[crypto_pwhash_SALTBYTES], unsigned char out_key[crypto_secretbox_KEYBYTES], const char *password)
{
    int result = crypto_pwhash(
        out_key,
        crypto_secretbox_KEYBYTES,
        password,
        strlen(password),
        salt,
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_DEFAULT
    );

    if (result != 0){
        fprintf(stderr, "key derivation failed (not enough memory?)\n");
        return -1;
    }

    return 0;
}

void read_master_password(char *out, const char *prompt){
    printf("%s", prompt);
    out[0] = '\0';
    scanf("%63s", out);
}

void trim(char *s){
    char *start = s;
    while (isspace((unsigned char)*start))
        start++;

    char *end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1]))
        end--;

    memmove(s, start, (size_t)(end - start));
    s[end - start] = '\0';
}

/* reads the old plaintext vault.txt (if it exists) and turns it into entries */
int vault_import_plaintext(Vault *v, const char *path){
    FILE *fp = fopen(path, "r");
    if (fp == NULL)
        return 0;

    char line[3 * FIELD_LENGTH + 8];
    int imported = 0;

    while (fgets(line, sizeof line, fp) != NULL){
        Entry e;
        memset(&e, 0, sizeof e);

        if (sscanf(line, "%63[^|]|%63[^|]|%63[^\r\n]", e.site, e.username, e.password) != 3)
            continue;

        trim(e.site);
        trim(e.username);
        trim(e.password);

        if (vault_add(v, &e) == 0)
            imported++;
    }

    fclose(fp);
    return imported;
}

/* loads and decrypts the vault.
   returns 1 when loaded, 0 when there is no vault file yet, -1 on error */
int vault_load(Vault *v, const char *path, unsigned char salt[crypto_pwhash_SALTBYTES], unsigned char key[crypto_secretbox_KEYBYTES])
{
    FILE *fp = NULL;
    unsigned char *cipher = NULL;
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    int result = -1;
    int attempt;

    fp = fopen(path, "rb");
    if (fp == NULL){
        if (errno == ENOENT)
            return 0;
        fprintf(stderr, "could not open %s: %s\n", path, strerror(errno));
        return -1;
    }

    char magic[MAGIC_LENGTH];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned long long cipher_len = 0;

    if (fread(magic, 1, sizeof magic, fp) != sizeof magic
        || fread(salt, 1, crypto_pwhash_SALTBYTES, fp) != crypto_pwhash_SALTBYTES
        || fread(nonce, 1, sizeof nonce, fp) != sizeof nonce
        || fread(&cipher_len, sizeof cipher_len, 1, fp) != 1){
        fprintf(stderr, "%s is truncated or not a vault file\n", path);
        goto done;
    }

    if (memcmp(magic, VAULT_MAGIC, MAGIC_LENGTH) != 0){
        fprintf(stderr, "%s is not a vault file\n", path);
        goto done;
    }

    if (cipher_len <= crypto_secretbox_MACBYTES || cipher_len > (unsigned long long)SIZE_MAX){
        fprintf(stderr, "%s is corrupted\n", path);
        goto done;
    }

    plain_len = (size_t)cipher_len - crypto_secretbox_MACBYTES;
    cipher = malloc((size_t)cipher_len);
    plain = malloc(plain_len);

    if (cipher == NULL || plain == NULL){
        fprintf(stderr, "mem allocation failed bruh %s\n", strerror(errno));
        goto done;
    }

    if (fread(cipher, 1, (size_t)cipher_len, fp) != (size_t)cipher_len){
        fprintf(stderr, "%s is truncated\n", path);
        goto done;
    }
    fclose(fp);
    fp = NULL;

    char password[MASTER_PASSWORD_LENGTH];

    for (attempt = 0; attempt < 3; attempt++){
        read_master_password(password, "Master password: ");

        if (password[0] == '\0'){
            fprintf(stderr, "no password entered\n");
            goto done;
        }
        if (derive_key(salt, key, password) != 0)
            goto done;

        if (crypto_secretbox_open_easy(plain, cipher, cipher_len, nonce, key) == 0)
            break;

        printf("wrong master password, try again\n");
    }

    sodium_memzero(password, sizeof password);

    if (attempt == 3){
        fprintf(stderr, "too many failed attempts\n");
        goto done;
    }

    if (plain_len < sizeof(uint64_t)){
        fprintf(stderr, "%s is corrupted\n", path);
        goto done;
    }

    uint64_t count;
    memcpy(&count, plain, sizeof count);

    if (count > (plain_len - sizeof count) / sizeof(Entry)
        || plain_len != sizeof count + (size_t)count * sizeof(Entry)){
        fprintf(stderr, "%s is corrupted\n", path);
        goto done;
    }

    for (uint64_t i = 0; i < count; i++){
        Entry e;
        memcpy(&e, plain + sizeof count + i * sizeof(Entry), sizeof e);
        if (vault_add(v, &e) != 0)
            goto done;
    }

    result = 1;

done:
    if (fp != NULL)
        fclose(fp);
    if (plain != NULL){
        sodium_memzero(plain, plain_len);
        free(plain);
    }
    free(cipher);
    return result;
}

int vault_save(const Vault *v, const char *path, const unsigned char salt[crypto_pwhash_SALTBYTES], const unsigned char key[crypto_secretbox_KEYBYTES])
{
    if (v->count > (SIZE_MAX - sizeof(uint64_t)) / sizeof(Entry)){
        fprintf(stderr, "vault is too big to save\n");
        return -1;
    }

    size_t plain_len = sizeof(uint64_t) + v->count * sizeof(Entry);
    size_t cipher_len = plain_len + crypto_secretbox_MACBYTES;
    unsigned long long stored_cipher_len = (unsigned long long)cipher_len;

    unsigned char *plain = malloc(plain_len);
    unsigned char *cipher = malloc(cipher_len);
    if (plain == NULL || cipher == NULL){
        fprintf(stderr, "mem allocation failed bruh %s\n", strerror(errno));
        free(plain);
        free(cipher);
        return -1;
    }

    uint64_t count = (uint64_t)v->count;
    memcpy(plain, &count, sizeof count);
    if (v->count > 0)
        memcpy(plain + sizeof count, v->items, v->count * sizeof(Entry));

    /* a fresh nonce every save, never reuse a nonce with the same key */
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);

    crypto_secretbox_easy(cipher, plain, plain_len, nonce, key);
    sodium_memzero(plain, plain_len);
    free(plain);

    FILE *fp = fopen(path, "wb");
    if (fp == NULL){
        fprintf(stderr, "could not open %s: %s\n", path, strerror(errno));
        free(cipher);
        return -1;
    }

    int ok = fwrite(VAULT_MAGIC, 1, MAGIC_LENGTH, fp) == MAGIC_LENGTH
          && fwrite(salt, 1, crypto_pwhash_SALTBYTES, fp) == crypto_pwhash_SALTBYTES
          && fwrite(nonce, 1, sizeof nonce, fp) == sizeof nonce
          && fwrite(&stored_cipher_len, sizeof stored_cipher_len, 1, fp) == 1
          && fwrite(cipher, 1, cipher_len, fp) == cipher_len;

    if (fclose(fp) != 0)
        ok = 0;

    free(cipher);

    if (!ok){
        fprintf(stderr, "could not write %s: %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

int main(void){
    Vault vault;
    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char key[crypto_secretbox_KEYBYTES];
    char password[MASTER_PASSWORD_LENGTH];

    if (sodium_init() < 0){
        printf("sodium init failed\n");
        return 1;
    }

    if (vault_init(&vault) != 0)
        return 1;

    int status = vault_load(&vault, VAULT_FILE, salt, key);

    if (status < 0){
        vault_free(&vault);
        return 1;
    }

    if (status == 0){
        /* first run: make a master password, then a fresh salt */
        read_master_password(password, "Create a master password: ");

        char confirm[MASTER_PASSWORD_LENGTH];
        read_master_password(confirm, "Confirm master password: ");

        if (password[0] == '\0' || strcmp(password, confirm) != 0){
            fprintf(stderr, "passwords do not match\n");
            sodium_memzero(password, sizeof password);
            vault_free(&vault);
            return 1;
        }

        randombytes_buf(salt, sizeof salt);

        if (derive_key(salt, key, password) != 0){
            sodium_memzero(password, sizeof password);
            vault_free(&vault);
            return 1;
        }
        sodium_memzero(password, sizeof password);

        int imported = vault_import_plaintext(&vault, PLAINTEXT_FILE);
        if (imported > 0)
            printf("imported %d entries from %s\n", imported, PLAINTEXT_FILE);
    }

    char choice[FIELD_LENGTH];

    while(1){
        printf("Add/a, List/l or Quit/q: ");
        if (scanf("%63s", choice) != 1)
            break;

        for (size_t i = 0; choice[i] != '\0'; i++){
            choice[i] = tolower((unsigned char) choice[i]);
        }

        if (strcmp(choice, "add") == 0 || strcmp(choice, "a") == 0 ){
            Entry entry;
            memset(&entry, 0, sizeof entry);

            printf("Enter info\n");

            printf("Site: ");
            scanf("%63s", entry.site);

            printf("Username: ");
            scanf("%63s", entry.username);

            printf("Password: ");
            scanf("%63s", entry.password);

            if (vault_add(&vault, &entry) != 0)
                continue;

            vault_print(&vault);
        }
        else if (strcmp(choice, "list") == 0 || strcmp(choice, "l") == 0){
            vault_print(&vault);
        }
        else if (strcmp(choice, "quit") == 0 || strcmp(choice, "q") == 0){
            break;
        }
        else{
            printf("type a, l or q bro\n");
        }
    }

    if (vault_save(&vault, VAULT_FILE, salt, key) != 0){
        vault_free(&vault);
        return 1;
    }

    printf("saved %zu entries to %s\n", vault.count, VAULT_FILE);
    vault_free(&vault);
    sodium_memzero(key, sizeof key);
    return 0;
}
