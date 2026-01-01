/*
 * globals.c - storage for data symbols referenced by the reconstructed slice.
 */
#include "reconstruction.h"

/*
 * Storage addressed symbolically by sub_40B260 as the source of the CGI
 * environment strings (getenv(&stream._old_offset), getenv(&stream._chain)).
 */
cgi_stream_t stream;
