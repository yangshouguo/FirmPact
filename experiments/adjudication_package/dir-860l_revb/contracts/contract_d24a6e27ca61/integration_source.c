/*
 * Reconstructed source-to-sink path for contract_d24a6e27ca61
 * (dir-860l_revb firmware update / SEAMA container parser).
 *
 *   entry : sub_40CEC0   @ 0x40cec0
 *   sink  : strcpy()     @ 0x44c538  (reached from sobj_add_string)
 *   caller: fwupdater_main @ 0x40e358
 *
 * Path: fwupdater_main -> sub_40CEC0 opens the file named by a1 ("r+"),
 * parses a 12-byte SEAMA header plus its metadata blob, and for every
 * "dev=<value>" metadata entry with no data payload it forwards the
 * attacker-controlled value (read into the local v20 buffer) to
 * sobj_add_string(), which stores it with strcpy() into the sobj buffer.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <arpa/inet.h>

/* -------------------------------------------------------------------- */
/* sobj: 24-byte string accumulator used by the SEAMA metadata parser.  */
/* Storage shape (byte offsets preserved from the original firmware):   */
/*   +0 next, +4 prev, +8 unused, +12 capacity, +16 length, +20 buffer  */
/* -------------------------------------------------------------------- */
typedef struct sobj {
    struct sobj  *next;    /* +0  */
    struct sobj  *prev;    /* +4  */
    void         *field;   /* +8  */
    unsigned int  cap;     /* +12 */
    unsigned int  len;     /* +16 */
    char         *buf;     /* +20 */
} sobj_t;

/* Fallback string returned by sobj_get_string when the buffer is NULL. */
static char unk_439F70[1] = { 0 };

/* SEAMA header: 12 bytes read straight off the stream. */
struct seama_hdr {
    unsigned char  magic[6];   /* +0  */
    unsigned short meta_len;   /* +6  (network order) */
    unsigned int   data_len;   /* +8  (network order) */
};

/* sobj_new @ 0x4274a4 */
sobj_t *sobj_new(void)
{
    sobj_t *v1;

    v1 = (sobj_t *)malloc(24);
    if (v1) {
        memset(v1, 0, 24);
        v1->prev = v1;
        v1->next = v1->prev;
    }
    return v1;
}

/* sobj_del @ 0x427568 */
int sobj_del(sobj_t *a1)
{
    if (!a1)
        return 0;
    if (a1->buf)
        free(a1->buf);
    free(a1);
    return 0;
}

/* sub_42761C @ 0x42761c : grow the backing buffer by 32 bytes. */
int sub_42761C(sobj_t *a1)
{
    if (!a1)
        return -1;
    if (a1->buf) {
        a1->cap += 32;
        a1->buf = (char *)realloc(a1->buf, a1->cap + 1);
    } else {
        a1->cap = 32;
        a1->buf = (char *)malloc(a1->cap + 1);
    }
    if (a1->buf)
        return 0;
    return -1;
}

/* sobj_get_length @ 0x42845c */
int sobj_get_length(sobj_t *a1)
{
    if (a1)
        return (int)a1->len;
    return 0;
}

/* sobj_get_string @ 0x427c8c */
void *sobj_get_string(sobj_t *a1)
{
    if (!a1)
        return 0;
    if (a1->buf)
        return a1->buf;
    return unk_439F70;
}

/* sobj_add_string @ 0x427888 : contains the strcpy() sink. */
int sobj_add_string(sobj_t *a1, const char *a2)
{
    unsigned int v4;

    if (!a1)
        return -1;
    if (!a2)
        return 0;
    v4 = strlen(a2);
    if (!v4)
        return 0;
    while (a1->cap - a1->len < v4) {
        if (sub_42761C(a1) < 0)
            return -1;
    }
    strcpy(a1->buf + a1->len, a2);   /* <-- sink @ 0x44c538 */
    a1->len += v4;
    return 0;
}

/* sub_40CEC0 @ 0x40cec0 : entry function (source of the taint). */
int sub_40CEC0(const char *a1)
{
    void *string;
    int v2;
    int v3;
    FILE *v5;
    FILE *v6;
    int v7;
    unsigned int v8;
    unsigned int i;
    int v10;
    const char *v11;
    int v12;
    int v13;
    int v14;
    sobj_t *v15;
    unsigned int v16;
    struct seama_hdr v17;
    unsigned char v20[1024];
    fpos_t v21;
    struct timeval v22;
    struct timeval v24;

    v5 = NULL;
    v6 = NULL;
    v11 = NULL;
    v12 = 0;
    v13 = 0;
    v14 = 0;
    v15 = sobj_new();
    if (v15) {
        v5 = fopen(a1, "r+");
        if (v5) {
            while (!feof(v5) && !ferror(v5)) {
                fgetpos(v5, &v21);
                if (fread(&v17, 12, 1, v5) != 1) {
                    v14 = 1;
                    printf("%s: unable to read SEAMA header!\n", "fwupdate");
                    break;
                }
                v16 = ntohs(v17.meta_len);
                if (v16 >= 0x401) {
                    v14 = 1;
                    printf("%s: meta too large!\n", "fwupdate");
                    break;
                }
                v8 = ntohl(v17.data_len);
                if (v8 && fread(v20, 1, 16, v5) != 16) {
                    v14 = 1;
                    printf("%s: checksum err!\n", "fwupdate");
                    break;
                }
                v7 = 28;
                if (v16) {
                    if (fread(v20, 1, v16, v5) != v16) {
                        v14 = 1;
                        printf("%s: SEAMA meta error!\n", "fwupdate");
                        break;
                    }
                    v7 = v16 + 28;
                    if (sobj_get_length(v15))
                        string = sobj_get_string(v15);
                    else
                        string = 0;
                    v11 = (const char *)string;
                    v13 = v12;
                    for (i = 0; i < v16; i += strlen((char *)&v20[i]) + 1) {
                        if (!strncasecmp("dev=", (char *)&v20[i], 4)) {
                            if (v8)
                                v11 = (const char *)&v20[i + 4];
                            else
                                sobj_add_string(v15, (char *)&v20[i + 4]);
                        } else if (!strcasecmp("noheader=1", (char *)&v20[i])) {
                            if (v8)
                                ++v13;
                            else
                                ++v12;
                        }
                    }
                }
                if (v8) {
                    if (!v11) {
                        while (v8 && !feof(v5) && !ferror(v5)) {
                            v2 = (int)v8;
                            if (v8 >= 0x401)
                                v2 = 1024;
                            v8 -= (unsigned int)fread(v20, 1, v2, v5);
                        }
                        break;
                    }
                    if (!v13) {
                        fsetpos(v5, &v21);
                        v8 += (unsigned int)v7;
                    }
                    printf("FWUPDATER: about to write %ld bytes data to %s\n",
                           (long)v8, v11);
                    gettimeofday(&v22, NULL);
                    v6 = fopen(v11, "w+");
                    while (v8 && !feof(v5) && !ferror(v5)) {
                        v3 = (int)v8;
                        if (v8 >= 0x401)
                            v3 = 1024;
                        v10 = (int)fread(v20, 1, v3, v5);
                        if (v6)
                            fwrite(v20, 1, v10, v6);
                        v8 -= (unsigned int)v10;
                    }
                    if (v6)
                        fclose(v6);
                    v6 = NULL;
                    gettimeofday(&v24, NULL);
                    if (v24.tv_usec < v22.tv_usec) {
                        v24.tv_usec += 1000000;
                        --v24.tv_sec;
                    }
                    printf("FWUPDATER: cost %d.%06d seconds\n",
                           (int)(v24.tv_sec - v22.tv_sec),
                           (int)(v24.tv_usec - v22.tv_usec));
                }
            }
        } else {
            v14 = 1;
            printf("%s: fopen err!\n", "fwupdate");
        }
    } else {
        v14 = 1;
        printf("%s: sobj_new() error!\n", "fwupdate");
    }
    if (v15)
        sobj_del(v15);
    if (v5)
        fclose(v5);
    if (v6)
        fclose(v6);
    return v14;
}

/*
 * fwupdater_main @ 0x40e358 : link-only definition.  It does not touch the
 * sink dataflow, so a minimal body suffices; the call edge to the entry
 * function is preserved so the reconstructed path stays reachable.
 */
void fwupdater_main(int a1, int a2)
{
    static const char fw_path[] = "";

    (void)a1;
    (void)a2;
    (void)sub_40CEC0(fw_path);
}
