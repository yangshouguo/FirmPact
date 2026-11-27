/*
 * Reconstruction for contract contract_13c04a26f4d6
 * source-to-sink path: sub_451E9C -> memset
 *
 * Entry function sub_451E9C() opens a file, MD5-hashes its contents, writes the
 * 16-byte digest into the caller-supplied buffer a2, then clears the MD5 context
 * on the stack with memset() before closing the file.
 *
 * Functions reconstructed: sub_451E9C (entry), md5_starts, sub_450C0C,
 * md5_update, md5_finish (taint closure), memset (sink).
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* IDA pseudo-types used by the decompilation. */
typedef unsigned char  _BYTE;
typedef unsigned short _WORD;
typedef unsigned int   _DWORD;
typedef int            _BOOL4;

/*
 * The decompiler emits MSVC-style sized base types (`unsigned __int8`,
 * `unsigned __int64`, `__int64`, ...).  Map the base names to plain C scalar
 * types so the signatures and casts remain valid under GCC/clang.
 */
#ifndef __int8
#define __int8  char
#endif
#ifndef __int16
#define __int16 short
#endif
#ifndef __int32
#define __int32 int
#endif
#ifndef __int64
#define __int64 long long
#endif

#ifndef HIDWORD
#define HIDWORD(x) ((unsigned int)(((unsigned __int64)(x)) >> 32))
#endif
#define BYTE1(x)  ((unsigned char)(((unsigned int)(x) >> 8)  & 0xFFu))
#define BYTE2(x)  ((unsigned char)(((unsigned int)(x) >> 16) & 0xFFu))
#define HIBYTE(x) ((unsigned char)(((unsigned int)(x) >> 24) & 0xFFu))

/*
 * MD5 padding constant (0x80 followed by zero bytes) referenced by md5_finish()
 * as byte_46BC30.  md5_finish() passes a length of at most 64 here.
 */
unsigned char byte_46BC30[128] = { 0x80 };

/* Forward declarations. */
int sub_451E9C(const char *a1, _BYTE *a2);
int md5_starts(_DWORD *a1);
int md5_finish(unsigned __int8 *a1, _BYTE *a2);
void md5_update(unsigned __int8 *a1, unsigned __int8 *a2, int a3);
unsigned int sub_450C0C(_DWORD *a1, unsigned __int8 *a2);

/* ------------------------------------------------------------------ */
/* 0x450bd0 : md5_starts                                              */
/* ------------------------------------------------------------------ */
int md5_starts(_DWORD *a1)
{
  int result; // $v0

  a1[5] = 271733878;
  a1[2] = 1732584193;
  result = -271733879;
  a1[3] = -271733879;
  a1[4] = -1732584194;
  *a1 = 0;
  a1[1] = 0;
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x450c0c : sub_450C0C  (MD5 transform of one 64-byte block)        */
/* ------------------------------------------------------------------ */
unsigned int sub_450C0C(_DWORD *a1, unsigned __int8 *a2)
{
  unsigned int v2; // $t8
  unsigned int v3; // $s7
  unsigned int v4; // $fp
  int v5; // $s5
  unsigned __int64 v6; // kr00_8
  unsigned int v7; // $t9
  unsigned __int64 v8; // kr08_8
  unsigned int v9; // $s7
  unsigned __int64 v10; // kr10_8
  unsigned int v11; // $t8
  int v12; // $s4
  unsigned __int64 v13; // kr18_8
  unsigned int v14; // $fp
  int v15; // $s6
  unsigned __int64 v16; // kr20_8
  unsigned int v17; // $t9
  int v18; // $s1
  unsigned __int64 v19; // kr28_8
  unsigned int v20; // $s7
  int v21; // $s3
  unsigned __int64 v22; // kr30_8
  unsigned int v23; // $t8
  int v24; // $t6
  unsigned __int64 v25; // kr38_8
  unsigned int v26; // $fp
  int v27; // $s0
  unsigned __int64 v28; // kr40_8
  unsigned int v29; // $t9
  int v30; // $s2
  unsigned __int64 v31; // kr48_8
  unsigned int v32; // $s7
  int v33; // $t5
  unsigned __int64 v34; // kr50_8
  unsigned int v35; // $t8
  int v36; // $t7
  unsigned __int64 v37; // kr58_8
  unsigned int v38; // $fp
  int v39; // $t3
  unsigned __int64 v40; // kr60_8
  unsigned int v41; // $t9
  int v42; // $t4
  unsigned __int64 v43; // kr68_8
  int v44; // $s7
  int v45; // $t1
  unsigned __int64 v46; // kr70_8
  unsigned int v47; // $t8
  int v48; // $t2
  unsigned __int64 v49; // kr78_8
  unsigned int v50; // $fp
  __int64 v51; // kr80_8
  unsigned int v52; // $t9
  unsigned __int64 v53; // kr88_8
  unsigned int v54; // $s7
  unsigned __int64 v55; // kr90_8
  unsigned int v56; // $t8
  unsigned __int64 v57; // kr98_8
  unsigned int v58; // $fp
  __int64 v59; // krA0_8
  unsigned int v60; // $t9
  unsigned __int64 v61; // krA8_8
  unsigned int v62; // $s7
  unsigned __int64 v63; // krB0_8
  unsigned int v64; // $t8
  unsigned __int64 v65; // krB8_8
  unsigned int v66; // $fp
  __int64 v67; // krC0_8
  unsigned int v68; // $t9
  unsigned __int64 v69; // krC8_8
  unsigned int v70; // $s7
  unsigned __int64 v71; // krD0_8
  unsigned int v72; // $t8
  unsigned __int64 v73; // krD8_8
  unsigned int v74; // $fp
  __int64 v75; // krE0_8
  unsigned int v76; // $t9
  unsigned __int64 v77; // krE8_8
  unsigned int v78; // $s7
  unsigned __int64 v79; // krF0_8
  unsigned int v80; // $t8
  unsigned __int64 v81; // krF8_8
  unsigned int v82; // $fp
  __int64 v83; // kr100_8
  unsigned int v84; // $t9
  unsigned __int64 v85; // kr108_8
  unsigned int v86; // $s7
  unsigned __int64 v87; // kr110_8
  unsigned int v88; // $t8
  unsigned __int64 v89; // kr118_8
  unsigned int v90; // $fp
  __int64 v91; // kr120_8
  unsigned int v92; // $t9
  unsigned __int64 v93; // kr128_8
  unsigned int v94; // $s7
  unsigned __int64 v95; // kr130_8
  unsigned int v96; // $t8
  unsigned __int64 v97; // kr138_8
  unsigned int v98; // $fp
  __int64 v99; // kr140_8
  unsigned int v100; // $t9
  unsigned __int64 v101; // kr148_8
  unsigned int v102; // $s7
  unsigned __int64 v103; // kr150_8
  unsigned int v104; // $t8
  unsigned __int64 v105; // kr158_8
  unsigned int v106; // $fp
  __int64 v107; // kr160_8
  unsigned int v108; // $t9
  unsigned __int64 v109; // kr168_8
  int v110; // $s7
  unsigned __int64 v111; // kr170_8
  unsigned int v112; // $t8
  unsigned __int64 v113; // kr178_8
  unsigned int v114; // $fp
  unsigned __int64 v115; // kr180_8
  unsigned int v116; // $t9
  unsigned __int64 v117; // kr188_8
  unsigned int v118; // $s7
  unsigned __int64 v119; // kr190_8
  unsigned int v120; // $t8
  unsigned __int64 v121; // kr198_8
  unsigned int v122; // $fp
  unsigned __int64 v123; // kr1A0_8
  unsigned int v124; // $t9
  unsigned __int64 v125; // kr1A8_8
  unsigned int v126; // $s7
  unsigned __int64 v127; // kr1B0_8
  unsigned int v128; // $t8
  unsigned __int64 v129; // kr1B8_8
  unsigned int v130; // $fp
  unsigned __int64 v131; // kr1C0_8
  unsigned int v132; // $t9
  unsigned __int64 v133; // kr1C8_8
  unsigned int v134; // $s7
  unsigned __int64 v135; // kr1D0_8
  unsigned int v136; // $t8
  unsigned __int64 v137; // kr1D8_8
  unsigned int v138; // $fp
  unsigned __int64 v139; // kr1E0_8
  unsigned int v140; // $t9
  unsigned __int64 v141; // kr1E8_8
  unsigned int v142; // $s7
  unsigned __int64 v143; // kr1F0_8
  int v144; // $t8
  unsigned __int64 v145; // $v1
  int v146; // $a1
  unsigned int result; // $v0
  int v148; // $a2
  int v149; // [sp+48h] [-8h]
  int v150; // [sp+4Ch] [-4h]

  v2 = a1[4];
  v3 = a1[5];
  v4 = a1[3];
  v5 = *a2 | (a2[1] << 8) | (a2[2] << 16) | (a2[3] << 24);
  v6 = (unsigned __int64)(((v2 ^ v3) & v4 ^ v3) + v5 + a1[2] - 680876936) << 7;
  v7 = (v6 | HIDWORD(v6)) + v4;
  v149 = a2[4] | (a2[5] << 8) | (a2[6] << 16) | (a2[7] << 24);
  v8 = (unsigned __int64)(((v4 ^ v2) & v7 ^ v2) + v149 + v3 - 389564586) << 12;
  v9 = (v8 | HIDWORD(v8)) + v7;
  v150 = a2[8] | (a2[9] << 8) | (a2[10] << 16) | (a2[11] << 24);
  v10 = (unsigned __int64)(((v7 ^ v4) & v9 ^ v4) + v150 + v2 + 606105819) << 17;
  v11 = (v10 | HIDWORD(v10)) + v9;
  v12 = a2[12] | (a2[13] << 8) | (a2[14] << 16) | (a2[15] << 24);
  v13 = (unsigned __int64)(((v9 ^ v7) & v11 ^ v7) + v12 + v4 - 1044525330) << 22;
  v14 = (v13 | HIDWORD(v13)) + v11;
  v15 = a2[16] | (a2[17] << 8) | (a2[18] << 16) | (a2[19] << 24);
  v16 = (unsigned __int64)(((v11 ^ v9) & v14 ^ v9) + v15 + v7 - 176418897) << 7;
  v17 = (v16 | HIDWORD(v16)) + v14;
  v18 = a2[20] | (a2[21] << 8) | (a2[22] << 16) | (a2[23] << 24);
  v19 = (unsigned __int64)(((v14 ^ v11) & v17 ^ v11) + v18 + v9 + 1200080426) << 12;
  v20 = (v19 | HIDWORD(v19)) + v17;
  v21 = a2[24] | (a2[25] << 8) | (a2[26] << 16) | (a2[27] << 24);
  v22 = (unsigned __int64)(((v17 ^ v14) & v20 ^ v14) + v21 + v11 - 1473231341) << 17;
  v23 = (v22 | HIDWORD(v22)) + v20;
  v24 = a2[28] | (a2[29] << 8) | (a2[30] << 16) | (a2[31] << 24);
  v25 = (unsigned __int64)(((v20 ^ v17) & v23 ^ v17) + v24 + v14 - 45705983) << 22;
  v26 = (v25 | HIDWORD(v25)) + v23;
  v27 = a2[32] | (a2[33] << 8) | (a2[34] << 16) | (a2[35] << 24);
  v28 = (unsigned __int64)(((v23 ^ v20) & v26 ^ v20) + v27 + v17 + 1770035416) << 7;
  v29 = (v28 | HIDWORD(v28)) + v26;
  v30 = a2[36] | (a2[37] << 8) | (a2[38] << 16) | (a2[39] << 24);
  v31 = (unsigned __int64)(((v26 ^ v23) & v29 ^ v23) + v30 + v20 - 1958414417) << 12;
  v32 = (v31 | HIDWORD(v31)) + v29;
  v33 = a2[40] | (a2[41] << 8) | (a2[42] << 16) | (a2[43] << 24);
  v34 = (unsigned __int64)(((v29 ^ v26) & v32 ^ v26) + v33 + v23 - 42063) << 17;
  v35 = (v34 | HIDWORD(v34)) + v32;
  v36 = a2[44] | (a2[45] << 8) | (a2[46] << 16) | (a2[47] << 24);
  v37 = (unsigned __int64)(((v32 ^ v29) & v35 ^ v29) + v36 + v26 - 1990404162) << 22;
  v38 = (v37 | HIDWORD(v37)) + v35;
  v39 = a2[48] | (a2[49] << 8) | (a2[50] << 16) | (a2[51] << 24);
  v40 = (unsigned __int64)(((v35 ^ v32) & v38 ^ v32) + v39 + v29 + 1804603682) << 7;
  v41 = (v40 | HIDWORD(v40)) + v38;
  v42 = a2[52] | (a2[53] << 8) | (a2[54] << 16) | (a2[55] << 24);
  v43 = (unsigned __int64)(((v38 ^ v35) & v41 ^ v35) + v42 + v32 - 40341101) << 12;
  v44 = (v43 | HIDWORD(v43)) + v41;
  v45 = a2[56] | (a2[57] << 8) | (a2[58] << 16) | (a2[59] << 24);
  v46 = (unsigned __int64)(((v41 ^ v38) & v44 ^ v38) + v45 + v35 - 1502002290) << 17;
  v47 = (v46 | HIDWORD(v46)) + v44;
  v48 = a2[60] | (a2[61] << 8) | (a2[62] << 16) | (a2[63] << 24);
  v49 = (unsigned __int64)(((v44 ^ v41) & v47 ^ v41) + v48 + v38 + 1236535329) << 22;
  v50 = (v49 | HIDWORD(v49)) + v47;
  v51 = 32LL * (((v50 ^ v47) & v44 ^ v47) + v149 + v41 - 165796510);
  v52 = (v51 | HIDWORD(v51)) + v50;
  v53 = (unsigned __int64)(((v52 ^ v50) & v47 ^ v50) + v21 + v44 - 1069501632) << 9;
  v54 = (v53 | HIDWORD(v53)) + v52;
  v55 = (unsigned __int64)(((v54 ^ v52) & v50 ^ v52) + v36 + v47 + 643717713) << 14;
  v56 = (v55 | HIDWORD(v55)) + v54;
  v57 = (unsigned __int64)(((v56 ^ v54) & v52 ^ v54) + v5 + v50 - 373897302) << 20;
  v58 = (v57 | HIDWORD(v57)) + v56;
  v59 = 32LL * (((v58 ^ v56) & v54 ^ v56) + v18 + v52 - 701558691);
  v60 = (v59 | HIDWORD(v59)) + v58;
  v61 = (unsigned __int64)(((v60 ^ v58) & v56 ^ v58) + v33 + v54 + 38016083) << 9;
  v62 = (v61 | HIDWORD(v61)) + v60;
  v63 = (unsigned __int64)(((v62 ^ v60) & v58 ^ v60) + v48 + v56 - 660478335) << 14;
  v64 = (v63 | HIDWORD(v63)) + v62;
  v65 = (unsigned __int64)(((v64 ^ v62) & v60 ^ v62) + v15 + v58 - 405537848) << 20;
  v66 = (v65 | HIDWORD(v65)) + v64;
  v67 = 32LL * (((v66 ^ v64) & v62 ^ v64) + v30 + v60 + 568446438);
  v68 = (v67 | HIDWORD(v67)) + v66;
  v69 = (unsigned __int64)(((v68 ^ v66) & v64 ^ v66) + v45 + v62 - 1019803690) << 9;
  v70 = (v69 | HIDWORD(v69)) + v68;
  v71 = (unsigned __int64)(((v70 ^ v68) & v66 ^ v68) + v12 + v64 - 187363961) << 14;
  v72 = (v71 | HIDWORD(v71)) + v70;
  v73 = (unsigned __int64)(((v72 ^ v70) & v68 ^ v70) + v27 + v66 + 1163531501) << 20;
  v74 = (v73 | HIDWORD(v73)) + v72;
  v75 = 32LL * (((v74 ^ v72) & v70 ^ v72) + v42 + v68 - 1444681467);
  v76 = (v75 | HIDWORD(v75)) + v74;
  v77 = (unsigned __int64)(((v76 ^ v74) & v72 ^ v74) + v150 + v70 - 51403784) << 9;
  v78 = (v77 | HIDWORD(v77)) + v76;
  v79 = (unsigned __int64)(((v78 ^ v76) & v74 ^ v76) + v24 + v72 + 1735328473) << 14;
  v80 = (v79 | HIDWORD(v79)) + v78;
  v81 = (unsigned __int64)(((v80 ^ v78) & v76 ^ v78) + v39 + v74 - 1926607734) << 20;
  v82 = (v81 | HIDWORD(v81)) + v80;
  v83 = 16LL * ((v82 ^ v80 ^ v78) + v18 + v76 - 378558);
  v84 = (v83 | HIDWORD(v83)) + v82;
  v85 = (unsigned __int64)((v84 ^ v82 ^ v80) + v27 + v78 - 2022574463) << 11;
  v86 = (v85 | HIDWORD(v85)) + v84;
  v87 = (unsigned __int64)((v86 ^ v84 ^ v82) + v36 + v80 + 1839030562) << 16;
  v88 = (v87 | HIDWORD(v87)) + v86;
  v89 = (unsigned __int64)((v88 ^ v86 ^ v84) + v45 + v82 - 35309556) << 23;
  v90 = (v89 | HIDWORD(v89)) + v88;
  v91 = 16LL * ((v90 ^ v88 ^ v86) + v149 + v84 - 1530992060);
  v92 = (v91 | HIDWORD(v91)) + v90;
  v93 = (unsigned __int64)((v92 ^ v90 ^ v88) + v15 + v86 + 1272893353) << 11;
  v94 = (v93 | HIDWORD(v93)) + v92;
  v95 = (unsigned __int64)((v94 ^ v92 ^ v90) + v24 + v88 - 155497632) << 16;
  v96 = (v95 | HIDWORD(v95)) + v94;
  v97 = (unsigned __int64)((v96 ^ v94 ^ v92) + v33 + v90 - 1094730640) << 23;
  v98 = (v97 | HIDWORD(v97)) + v96;
  v99 = 16LL * ((v98 ^ v96 ^ v94) + v42 + v92 + 681279174);
  v100 = (v99 | HIDWORD(v99)) + v98;
  v101 = (unsigned __int64)((v100 ^ v98 ^ v96) + v5 + v94 - 358537222) << 11;
  v102 = (v101 | HIDWORD(v101)) + v100;
  v103 = (unsigned __int64)((v102 ^ v100 ^ v98) + v12 + v96 - 722521979) << 16;
  v104 = (v103 | HIDWORD(v103)) + v102;
  v105 = (unsigned __int64)((v104 ^ v102 ^ v100) + v21 + v98 + 76029189) << 23;
  v106 = (v105 | HIDWORD(v105)) + v104;
  v107 = 16LL * ((v106 ^ v104 ^ v102) + v30 + v100 - 640364487);
  v108 = (v107 | HIDWORD(v107)) + v106;
  v109 = (unsigned __int64)((v108 ^ v106 ^ v104) + v39 + v102 - 421815835) << 11;
  v110 = (v109 | HIDWORD(v109)) + v108;
  v111 = (unsigned __int64)((v110 ^ v108 ^ v106) + v48 + v104 + 530742520) << 16;
  v112 = (v111 | HIDWORD(v111)) + v110;
  v113 = (unsigned __int64)((v112 ^ v110 ^ v108) + v150 + v106 - 995338651) << 23;
  v114 = (v113 | HIDWORD(v113)) + v112;
  v115 = (unsigned __int64)(((~v110 | v114) ^ v112) + v5 + v108 - 198630844) << 6;
  v116 = (v115 | HIDWORD(v115)) + v114;
  v117 = (unsigned __int64)(((~v112 | v116) ^ v114) + v24 + v110 + 1126891415) << 10;
  v118 = (v117 | HIDWORD(v117)) + v116;
  v119 = (unsigned __int64)(((~v114 | v118) ^ v116) + v45 + v112 - 1416354905) << 15;
  v120 = (v119 | HIDWORD(v119)) + v118;
  v121 = (unsigned __int64)(((~v116 | v120) ^ v118) + v18 + v114 - 57434055) << 21;
  v122 = (v121 | HIDWORD(v121)) + v120;
  v123 = (unsigned __int64)(((~v118 | v122) ^ v120) + v39 + v116 + 1700485571) << 6;
  v124 = (v123 | HIDWORD(v123)) + v122;
  v125 = (unsigned __int64)(((~v120 | v124) ^ v122) + v12 + v118 - 1894986606) << 10;
  v126 = (v125 | HIDWORD(v125)) + v124;
  v127 = (unsigned __int64)(((~v122 | v126) ^ v124) + v33 + v120 - 1051523) << 15;
  v128 = (v127 | HIDWORD(v127)) + v126;
  v129 = (unsigned __int64)(((~v124 | v128) ^ v126) + v149 + v122 - 2054922799) << 21;
  v130 = (v129 | HIDWORD(v129)) + v128;
  v131 = (unsigned __int64)(((~v126 | v130) ^ v128) + v27 + v124 + 1873313359) << 6;
  v132 = (v131 | HIDWORD(v131)) + v130;
  v133 = (unsigned __int64)(((~v128 | v132) ^ v130) + v48 + v126 - 30611744) << 10;
  v134 = (v133 | HIDWORD(v133)) + v132;
  v135 = (unsigned __int64)(((~v130 | v134) ^ v132) + v21 + v128 - 1560198380) << 15;
  v136 = (v135 | HIDWORD(v135)) + v134;
  v137 = (unsigned __int64)(((~v132 | v136) ^ v134) + v42 + v130 + 1309151649) << 21;
  v138 = (v137 | HIDWORD(v137)) + v136;
  v139 = (unsigned __int64)(((~v134 | v138) ^ v136) + v15 + v132 - 145523070) << 6;
  v140 = (v139 | HIDWORD(v139)) + v138;
  v141 = (unsigned __int64)(((~v136 | v140) ^ v138) + v36 + v134 - 1120210379) << 10;
  v142 = (v141 | HIDWORD(v141)) + v140;
  v143 = (unsigned __int64)(((~v138 | v142) ^ v140) + v150 + v136 + 718787259) << 15;
  v144 = (v143 | HIDWORD(v143)) + v142;
  v145 = (unsigned __int64)(((~v140 | v144) ^ v142) + v30 + v138 - 343485551) << 21;
  a1[2] += v140;
  v146 = a1[3] + (v145 | HIDWORD(v145)) + v144;
  result = a1[5] + v142;
  v148 = a1[4] + v144;
  a1[5] = result;
  a1[3] = v146;
  a1[4] = v148;
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x451b00 : md5_update                                              */
/* ------------------------------------------------------------------ */
void md5_update(unsigned __int8 *a1, unsigned __int8 *a2, int a3)
{
  signed int v3; // $s0
  unsigned __int8 *v5; // $s1
  int v6; // $v1
  unsigned int v7; // $a0
  int v8; // $s4
  int v9; // $s3
  _BOOL4 v10; // $v0

  v3 = a3;
  v5 = a2;
  if ( a3 > 0 )
  {
    v6 = *(_DWORD *)a1;
    v7 = *(_DWORD *)a1 + a3;
    v8 = v6 & 0x3F;
    v9 = 64 - v8;
    *(_DWORD *)a1 = v7;
    if ( v7 < a3 )
      ++*((_DWORD *)a1 + 1);
    v10 = a3 < 64;
    if ( (v6 & 0x3F) != 0 )
    {
      if ( a3 >= v9 )
      {
        memcpy(&a1[v8 + 24], a2, 64 - (v6 & 0x3F));
        sub_450C0C((_DWORD *)a1, a1 + 24);
        v3 -= v9;
        v5 += v9;
        v8 = 0;
      }
      v10 = v3 < 64;
    }
    if ( !v10 )
    {
      do
      {
        v3 -= 64;
        sub_450C0C((_DWORD *)a1, v5);
        v5 += 64;
      }
      while ( v3 >= 64 );
    }
    if ( v3 > 0 )
      memcpy(&a1[v8 + 24], v5, v3);
  }
}

/* ------------------------------------------------------------------ */
/* 0x451c5c : md5_finish                                              */
/* ------------------------------------------------------------------ */
int md5_finish(unsigned __int8 *a1, _BYTE *a2)
{
  unsigned int v2; // $v1
  int v4; // $a0
  unsigned int v5; // $t4
  int v6; // $t5
  int result; // $v0
  unsigned __int8 v9[8]; // [sp+18h] [-8h] BYREF

  v2 = *(_DWORD *)a1;
  v4 = (*(_DWORD *)a1 >> 29) | (8 * *((_DWORD *)a1 + 1));
  v5 = v2 & 0x3F;
  v2 *= 8;
  v6 = 56 - v5;
  v9[1] = BYTE2(v2);
  v9[2] = BYTE1(v2);
  v9[3] = HIBYTE(v2);
  v9[5] = BYTE2(v4);
  v9[6] = BYTE1(v4);
  v9[7] = HIBYTE(v4);
  v9[0] = v2;
  v9[4] = v4;
  if ( v5 >= 0x38 )
    v6 = 120 - v5;
  md5_update(a1, byte_46BC30, v6);
  md5_update(a1, v9, 8);
  *a2 = *((_DWORD *)a1 + 2);
  a2[1] = BYTE2(*((_DWORD *)a1 + 2));
  a2[2] = *((_WORD *)a1 + 4);
  a2[3] = a1[8];
  a2[4] = *((_DWORD *)a1 + 3);
  a2[5] = BYTE2(*((_DWORD *)a1 + 3));
  a2[6] = *((_WORD *)a1 + 6);
  a2[7] = a1[12];
  a2[8] = *((_DWORD *)a1 + 4);
  a2[9] = BYTE2(*((_DWORD *)a1 + 4));
  a2[10] = *((_WORD *)a1 + 8);
  a2[11] = a1[16];
  a2[12] = *((_DWORD *)a1 + 5);
  a2[13] = BYTE2(*((_DWORD *)a1 + 5));
  a2[14] = *((_WORD *)a1 + 10);
  result = a1[20];
  a2[15] = result;
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x451e9c : sub_451E9C  (entry)  -> memset (sink)                   */
/* ------------------------------------------------------------------ */
int sub_451E9C(const char *a1, _BYTE *a2)
{
  FILE *v3; // $s0
  int result; // $v0
  size_t v5; // $a2
  _DWORD s[54]; // [sp+18h] [-4D8h] BYREF
  unsigned __int8 v7[1024]; // [sp+F0h] [-400h] BYREF

  v3 = fopen(a1, "rb");
  result = 1;
  if ( v3 )
  {
    md5_starts(s);
    while ( 1 )
    {
      v5 = fread(v7, 1u, 0x400u, v3);
      if ( !v5 )
        break;
      md5_update((unsigned __int8 *)s, v7, v5);
    }
    md5_finish((unsigned __int8 *)s, a2);
    memset(s, 0, sizeof(s));
    if ( ferror(v3) )
    {
      fclose(v3);
      return 2;
    }
    else
    {
      fclose(v3);
      return 0;
    }
  }
  return result;
}

/* ------------------------------------------------------------------ */
/* 0x1006f060 : memset  (sink, external libc import)                  */
/* Reconstructed with standard semantics from the extern reference.   */
/* ------------------------------------------------------------------ */
void *memset(void *s, int c, size_t n)
{
  volatile unsigned char *p = (volatile unsigned char *)s;
  unsigned char v = (unsigned char)c;
  size_t i;

  for ( i = 0; i < n; ++i )
    p[i] = v;
  return s;
}
