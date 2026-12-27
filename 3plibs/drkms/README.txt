drkms wire format code for fcrypt KMS key slots
================================================

12/27/2026. These files are copied from drkms, the DataReel key server
(git repository drkms, commit eec42f4), for the fcrypt drkms client
(src/fckms.cpp, include/fckms.h):

  drkms_proto.h    the wire protocol constants (include/drkms_proto.h),
                   unchanged
  drkms_msg.h/.cpp the DRKQ request and DRKR reply codec
                   (include/drkms_msg.h, src/drkms_msg.cpp), unchanged
                   except that it includes drkms_codec.h
  drkms_codec.h/.cpp  the byte encoders, the text rules, the Reader and
                   the DRKW blob codec, taken from drkms_crypto.h/.cpp
                   and drkms_blob.h/.cpp without any cryptography, so
                   the client builds with OpenSSL 1.1.1 (the RHEL 8 FIPS
                   build) and on Windows. The client never wraps or
                   unwraps a key itself: the key server does.

LICENSE

drkms is released under the GNU General Public License version 3 or
later. DataReel Software Development, the copyright holder of drkms,
licenses these copies to fcrypt under the GNU Lesser General Public
License version 2.1 or later, the license of fcrypt, as each file's
header says. Changes made to these files in fcrypt are under the same
LGPL terms. When drkms changes its wire format, copy the files again
from drkms and keep these headers.
