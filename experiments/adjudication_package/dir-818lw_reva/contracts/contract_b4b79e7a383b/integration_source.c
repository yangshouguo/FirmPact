/*
 * Reconstruction for contract_b4b79e7a383b
 * source-to-sink path: sub_408110 -> fopen
 *
 * Entry function: sub_408110 (0x408110)
 * Sink function:  fopen    (0x43add0) -- external libc symbol (`.extern fopen`,
 *                 no decompilable body), provided by the C library.
 *
 * The filename handed to the sink comes from argv -i optarg (fully
 * attacker-controlled) and is propagated into fopen(filename, "r+") and into
 * the per-seama-entity fopen(string, "w+") written through the device/meta
 * parsing loop.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* sobj container (taint closure of sub_408110)                        */
/* ------------------------------------------------------------------ */

#include "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_b4b79e7a383b/phase_05/agent7_fuzzer_generator/firmfuzz_hook_runtime/firmfuzz_sink_hooks.h"
typedef struct sobj {
  struct sobj *next;   /* offset 0x00 */
  struct sobj *prev;   /* offset 0x04 */
  unsigned int unk2;   /* offset 0x08 */
  unsigned int cap;    /* offset 0x0c */
  unsigned int len;    /* offset 0x10 */
  char *data;          /* offset 0x14 */
} sobj;

/* 0x41763c */
sobj *sobj_new(void)
{
  sobj *r;

  r = (sobj *)malloc(0x18u);
  if (r) {
    r->unk2 = 0;
    r->cap = 0;
    r->len = 0;
    r->data = 0;
    r->prev = r;
    r->next = r;
  }
  return r;
}

/* 0x416278 */
int sobj_get_length(sobj *a1)
{
  if (a1)
    return (int)a1->len;
  return 0;
}

/* 0x416204 */
const char *sobj_get_string(sobj *a1)
{
  if (a1) {
    if (a1->data)
      return a1->data;
    return "";
  }
  return 0;
}

/* 0x4167f4 : grow the sobj string buffer */
int sub_4167F4(sobj *a1)
{
  char *v2;
  unsigned int v3;

  if (!a1)
    return -1;
  v2 = a1->data;
  if (v2) {
    v3 = a1->cap;
    a1->cap = v3 + 32;
    a1->data = (char *)realloc(v2, v3 + 33);
  } else {
    a1->cap = 32;
    a1->data = (char *)malloc(0x21u);
  }
  if (!a1->data)
    return -1;
  return 0;
}

/* 0x416878 */
int sobj_add_string(sobj *a1, const char *a2)
{
  size_t v3;
  const char *v4;
  unsigned int v5;
  unsigned int v9;
  int v7;
  char *srca;

  if (!a1)
    return -1;
  if (!a2)
    return 0;
  v3 = strlen(a2);
  v4 = a2;
  v5 = (unsigned int)v3;
  if (!v3)
    return 0;
  while (1) {
    v9 = a1->len;
    if (a1->cap - v9 >= v5)
      break;
    srca = (char *)v4;
    v7 = sub_4167F4(a1);
    v4 = srca;
    if (v7 < 0)
      return -1;
  }
  strcpy(a1->data + v9, v4);
  a1->len += v5;
  return 0;
}

/* 0x4166d0 */
void sobj_del(sobj *ptr)
{
  if (ptr) {
    if (ptr->data)
      free(ptr->data);
    free(ptr);
  }
}

/* ------------------------------------------------------------------ */
/* entry: sub_408110 (0x408110)                                       */
/* ------------------------------------------------------------------ */

typedef struct seama_hdr {
  unsigned char pad[6];      /* offset 0x00 (incl. unused header byte) */
  unsigned short meta_len;   /* offset 0x06 (v27) */
  unsigned int  data_len;    /* offset 0x08 (v28) */
} seama_hdr_t;

int sub_408110(char *a1)
{
  sobj *v1;
  int v2;
  FILE *v3;
  int v4;
  int v5;
  const char *string;
  const char *v7 = 0;
  size_t v8;
  unsigned int v9;
  int v10;
  size_t v11;
  char *v12;
  int v13;
  size_t v14;
  int v15;
  size_t v16;
  FILE *v17;
  size_t v18;
  int v19;
  size_t v20;
  int result;
  struct timeval tv_start;
  struct timeval tv_end;
  seama_hdr_t hdr;
  unsigned char v30[1028];
  char *s;
  size_t v32;
  fpos_t pos;
  char *filename;

  filename = a1;
  v1 = sobj_new();
  if (!v1) {
    v2 = 1;
    printf("%s: sobj_new() error!\n", "fwupdate");
    return v2;
  }
  v3 = sink_hook_fopen(filename, "r+");
  if (v3) {
    v4 = 0;
    v5 = 0;
    string = 0;
    while (!feof(v3)) {
      v2 = 0;
      if (ferror(v3))
        goto LABEL_61;
      fgetpos(v3, &pos);
      if (fread(&hdr, 0xCu, 1u, v3) != 1) {
        v7 = "%s: unable to read SEAMA header!\n";
        goto LABEL_16;
      }
      v8 = hdr.meta_len;
      if (hdr.meta_len >= 0x401u) {
        v7 = "%s: meta too large!\n";
        goto LABEL_16;
      }
      v9 = hdr.data_len;
      if (hdr.data_len && fread(v30, 1u, 0x10u, v3) != 16) {
        v7 = "%s: checksum err!\n";
        goto LABEL_16;
      }
      v10 = 28;
      if (v8) {
        v32 = fread(v30, 1u, v8, v3);
        if (v32 != v8) {
          v7 = "%s: SEAMA meta error!\n";
          goto LABEL_16;
        }
        string = 0;
        v4 = v5;
        if (sobj_get_length(v1)) {
          string = sobj_get_string(v1);
          v4 = v5;
        }
        v11 = 0;
        v12 = (char *)v30;
        do {
          s = v12;
          v13 = strncasecmp("dev=", v12, 4u);
          v14 = v11 + 4;
          if (v13) {
            if (!strcasecmp("noheader=1", s)) {
              if (v9)
                ++v4;
              else
                ++v5;
            }
          } else if (v9) {
            string = (const char *)&v30[v14];
          } else {
            sobj_add_string(v1, (const char *)&v30[v14]);
          }
          v11 += strlen(s) + 1;
          v12 = (char *)&v30[v11];
        } while (v11 < v32);
        v10 = (int)(v32 + 28);
      }
      if (v9) {
        if (!string) {
          while (!feof(v3)) {
            v15 = ferror(v3);
            v16 = 1024;
            if (v9 < 0x401)
              v16 = v9;
            if (v15) {
              v2 = 0;
              goto LABEL_61;
            }
            v9 -= (unsigned int)fread(v30, 1u, v16, v3);
            if (!v9) {
              v2 = 0;
              goto LABEL_61;
            }
          }
          break;
        }
        if (!v4) {
          v9 += v10;
          fsetpos(v3, &pos);
        }
        printf("FWUPDATER: about to write %ld bytes data to %s\n",
               (long)v9, string);
        gettimeofday(&tv_start, 0);
        v17 = sink_hook_fopen(string, "w+");
        while (v9 && !feof(v3)) {
          v19 = ferror(v3);
          v20 = 1024;
          if (v9 < 0x401)
            v20 = v9;
          if (v19)
            break;
          v18 = fread(v30, 1u, v20, v3);
          v9 -= (unsigned int)v18;
          if (v17)
            fwrite(v30, 1u, v18, v17);
        }
        if (v17)
          fclose(v17);
        gettimeofday(&tv_end, 0);
        if (tv_end.tv_usec < tv_start.tv_usec) {
          tv_end.tv_usec += 1000000;
          tv_end.tv_sec--;
        }
        printf("FWUPDATER: cost %d.%06d seconds\n",
               (int)(tv_end.tv_sec - tv_start.tv_sec),
               (int)(tv_end.tv_usec - tv_start.tv_usec));
      }
    }
    v2 = 0;
  } else {
    v7 = "%s: fopen err!\n";
LABEL_16:
    v2 = 1;
    printf(v7, "fwupdate");
  }
LABEL_61:
  sobj_del(v1);
  result = v2;
  if (v3) {
    fclose(v3);
    return v2;
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* link-only: fwupdater_main (0x408710) -- caller that supplies argv   */
/* -i optarg as the sink filename.                                     */
/* ------------------------------------------------------------------ */

int  dword_437C90;
char *dword_437C94;

int  seama_file_check(char *filename);
void fwupgrade_log(int status);
void sub_408688(int status);
void sub_4086CC(int status);

void fwupdater_main(int a1, char *const *a2)
{
  int v3;
  int v4;
  int v5;
  int v6;

  while (1) {
    v4 = getopt(a1, a2, "hi:v:");
    if (v4 <= 0)
      break;
    if (v4 == 105) {
      dword_437C94 = optarg;
    } else {
      v3 = -1;
      if (v4 != 118) {
        if (v4 == 104)
          v3 = 0;
        sub_4086CC(v3);
      }
      dword_437C90 = 1;
      dword_437C94 = optarg;
    }
  }
  if (!dword_437C94)
    sub_4086CC(-1);
  if (dword_437C90 == 1) {
    v5 = seama_file_check(dword_437C94);
  } else {
    v5 = sub_408110(dword_437C94);
    fwupgrade_log(v5);
  }
  v6 = v5;
  if (dword_437C90 != 1)
    v6 = 0;
  sub_408688(v6);
}

/* ------------------------------------------------------------------ */
/* off-path callees referenced only by fwupdater_main (not on the      */
/* source-to-sink path): linkable minimal bodies.                      */
/* ------------------------------------------------------------------ */

int seama_file_check(char *filename)
{
  (void)filename;
  return 0;
}

void fwupgrade_log(int status)
{
  (void)status;
}

void sub_408688(int status)
{
  (void)status;
}

void sub_4086CC(int status)
{
  (void)status;
}
