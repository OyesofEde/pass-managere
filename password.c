#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <sodium.h>

#define FIELD_LENGTH 64
#define CIPHER_FIELD_LENGTH 128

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

void vault_init(Vault *v){
    v->count = 0;
    v->capacity = 4;
    v->items = malloc(v->capacity * sizeof(Entry));

    if (v->items == NULL){
        v->capacity = 0;
        fprintf(stderr, "mem allocation failed bruh %s\n", strerror(errno));
        return;
    }
    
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
    for (size_t i = 0; i < v->count; i++){
        printf("[%zu]   Site: %s   Username: %s   Pass: %s \n", 
        i, v->items[i].site, v->items[i].username, v->items[i].password);
    }
}

int crypto_pwhash(unsigned char * const out,
                  unsigned long long outlen,
                  const char * const passwd,
                  unsigned long long passwdlen,
                  const unsigned char * const salt,
                  unsigned long long opslimit,
                  size_t memlimit, int alg);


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
        return -1;
    }

    return 0;
}

int main(void){
    Vault vault;
    vault_init(&vault);

    if (sodium_init() < 0){
        printf("sodium init failed\n");
        return 1;
    }
    
    char choice[FIELD_LENGTH];

    while(1){
        printf("Type Add or A to save pass or quit or q to stop saving: ");
        scanf("%63s", choice); 
        for (size_t i=0; choice[i] != '\0'; i++){
        choice[i] = tolower((unsigned char) choice[i]);
    }
        if (strcmp(choice, "add") == 0 || strcmp(choice, "a") == 0 ){
            Entry entry;
            printf("Enter info\n");

            printf("Site: ");
            scanf("%63s", entry.site);

            printf("Username: ");
            scanf("%63s", entry.username);

            printf("Password: ");
            scanf("%63s", entry.password);

            vault_add(&vault,&entry);
            vault_print(&vault);

        }
        else if (strcmp(choice, "quit") == 0 || strcmp(choice, "q") == 0)
        {
           break;
        }
        else{
            printf("type q or a bro\n");
        }
        

    }

    FILE * fp = fopen("vault.txt", "a");
    if (fp == NULL){
        fprintf(stderr, "could not open file: %s\n", strerror(errno));
        return -1;
    }

    for (size_t i=0; i < vault.count; i++){
        fprintf(fp, "%s | %s | %s\n",
        vault.items[i].site,
        vault.items[i].username,
        vault.items[i].password);
    }

    fclose(fp);
    vault_print(&vault);
    vault_free(&vault);
    return 0;
}