#!/bin/bash
# 12/27/2026: Tests for KMS key slots (type 7): fcrypt --add-kms-user,
# fdecrypt --kms and --list-users, --remove-user=kms:<kek>, the kms: and
# drop-kms: rekey lines, the break-glass rules, client.conf, failover,
# pins, the context check and old releases.
#
# Usage: ./run_kms_tests.sh [old_build_dir ...]
#   old_build_dir  console/linux or rhel10 folders with an older fcrypt and
#                  fdecrypt (2026.110, 2026.111): their rekey drops the KMS
#                  slot, and their fdecrypt still opens the file with the
#                  password
#   DRKMS_SRC=dir  the drkms git clone (default ~/git/drkms). Its HEAD is
#                  built once with make in ~/tmp/fcrypt_kms_drkms_<commit>.
#   DRKMS_BUILD=dir  use drkms, drkms-testhooks and drkmsctl from dir
#   FCRYPT_FIPS=1  run fcrypt, fdecrypt and both drkms nodes in FIPS mode
#
# A local drkms pair (node-a primary, node-b a sealed copy) is started on
# 127.0.0.1 with a throwaway CA, certificates, shares and passphrases made
# under ~/tmp for this run; nothing outside is read. Both nodes are
# stopped at the end. Run after building fcrypt and fdecrypt with make.

NEW_DIR=$(cd $(dirname $0) && pwd)
FC=${NEW_DIR}/fcrypt
FD=${NEW_DIR}/fdecrypt
testDIR=${HOME}/tmp/fcrypt_kms_testing_$(date +%Y_%m_%d_%H%M%S)
logFILE=${testDIR}/fcrypt_kms_testing.log
PW='Known-Pass#2026'
passed=0
failed=0

for p in ${FC} ${FD}; do
    if [ ! -f ${p} ]; then
	echo "ERROR: Missing ${p}, run make first"
	exit 1
    fi
done
mkdir -p ${testDIR}
chmod 700 ${testDIR}
cd ${testDIR}

pass() { echo "Passed: $1" | tee -a ${logFILE}; passed=$((passed+1)); }
fail() { echo "FAILED: $1" | tee -a ${logFILE}; failed=$((failed+1)); }
check() { if [ "$1" -eq 0 ]; then pass "$2"; else fail "$2"; fi; }
sum() { sha256sum $1 | cut -d' ' -f1; }
expect() { # wanted-exit description command...
    local want=$1 what=$2; shift 2
    "$@" >out.txt 2>err.txt
    local got=$?
    cat out.txt err.txt >> ${logFILE}
    if [ "${got}" = "${want}" ]; then pass "${what}"; else fail "${what} (exit ${got}, wanted ${want}: $(head -c 300 err.txt | tr '\n' ' '))"; fi
}

FIPS=0
FON=off
if [ "${FCRYPT_FIPS}" = "1" ]; then FIPS=1; FON=on; fi
echo "fcrypt KMS slot tests (FIPS mode ${FON}) in ${testDIR}" | tee -a ${logFILE}

# ---- drkms: build once, from a copy of the clone's HEAD ----
if [ "${DRKMS_BUILD}" = "" ]; then
    DRKMS_SRC=${DRKMS_SRC:-${HOME}/git/drkms}
    rev=$(git -C ${DRKMS_SRC} rev-parse --short HEAD 2>/dev/null)
    if [ "${rev}" = "" ]; then
	echo "ERROR: ${DRKMS_SRC} is not a drkms git clone, set DRKMS_SRC or DRKMS_BUILD"
	exit 1
    fi
    DSRC=${HOME}/tmp/fcrypt_kms_drkms_${rev}
    DRKMS_BUILD=${DSRC}/build
    if [ ! -x ${DRKMS_BUILD}/drkms-testhooks ] || [ ! -x ${DRKMS_BUILD}/drkmsctl ]; then
	echo "Building drkms ${rev} in ${DSRC}" | tee -a ${logFILE}
	rm -rf ${DSRC}; mkdir -p ${DSRC}
	git -C ${DRKMS_SRC} archive HEAD | tar -x -C ${DSRC}
	(cd ${DSRC} && make -j8 build/drkms-testhooks build/drkmsctl) > ${testDIR}/drkms_build.log 2>&1
	if [ ! -x ${DRKMS_BUILD}/drkms-testhooks ]; then
	    echo "ERROR: drkms build failed, see ${testDIR}/drkms_build.log"
	    exit 1
	fi
    fi
    MKCERTS=${DSRC}/tests/make_test_certs.sh
else
    MKCERTS=${DRKMS_SRC:-${HOME}/git/drkms}/tests/make_test_certs.sh
fi
CTL=${DRKMS_BUILD}/drkmsctl
NODE=${DRKMS_BUILD}/drkms-testhooks

# ---- A local drkms pair ----
C=${testDIR}/certs
sh ${MKCERTS} ${C} >/dev/null 2>&1
check $? "throwaway CA and certificates"
BASE=$((48700 + ($$ % 40) * 10))
PA=${BASE}; PB=$((BASE+1)); RB=$((BASE+2)); DEAD=$((BASE+3)); DEAD2=$((BASE+4))
FIPSOPT=""
[ ${FIPS} = 1 ] && FIPSOPT="--fips"
opt() { echo "--node=127.0.0.1:$2 --cert=${C}/$1.crt --key=${C}/$1.key --ca=${C}/ca.crt --timeout=15 ${FIPSOPT}"; }
change_id() { sed -n 's/^pending approval: change \([0-9a-f]\{32\}\).*/\1/p' out.txt; }
gated() { # proposer approver args...
    local who=$1 by=$2; shift 2
    ${CTL} $(opt ${who} ${PA}) "$@" >out.txt 2>err.txt || return 1
    local id=$(change_id)
    [ -n "${id}" ] || return 2
    ${CTL} $(opt ${by} ${PA}) approve ${id} >>${logFILE} 2>&1
}
wait_state() { # port state seconds
    local i
    for i in $(seq 1 $(( $3 * 5 ))); do
	if ${CTL} $(opt op1 $1) status 2>/dev/null | grep -q "^node .*: $2"; then return 0; fi
	sleep 0.2
    done
    return 1
}
for n in a b; do mkdir -p node-$n; chmod 700 node-$n; done
cat > node-a/drkms.conf <<EOT
node_name node-a
listen 127.0.0.1:${PA}
cert ${C}/node-a.crt
key ${C}/node-a.key
ca ${C}/ca.crt
state_dir ${testDIR}/node-a
audit_log ${testDIR}/node-a/audit.log
audit_syslog off
unseal shares
shares_k 2
shares_n 3
approve_k 2
repl_role primary
repl_copy 127.0.0.1:${RB}
fips ${FON}
EOT
cat > node-b/drkms.conf <<EOT
node_name node-b
listen 127.0.0.1:${PB}
cert ${C}/node-b.crt
key ${C}/node-b.key
ca ${C}/ca.crt
state_dir ${testDIR}/node-b
audit_log ${testDIR}/node-b/audit.log
audit_syslog off
repl_role copy
repl_listen 127.0.0.1:${RB}
repl_peer_cn node-a
peer 127.0.0.1:${PA}
peer_unseal_wait 600
fips ${FON}
EOT
printf 'kms-test-share-one\nkms-test-share-two\nkms-test-share-three\n' > init.pass
chmod 600 init.pass
${CTL} init -c node-a/drkms.conf --share-dir=${testDIR}/shares --passphrase-fd=3 \
    --operator=op1:${C}/op1.crt --operator=op2:${C}/op2.crt --operator=op3:${C}/op3.crt \
    --peer=node-a:${C}/node-a.crt:127.0.0.1 --peer=node-b:${C}/node-b.crt:127.0.0.2 \
    --node-mode=node-b:peer,shares 3<init.pass >>${logFILE} 2>&1
check $? "drkmsctl init"
${NODE} -c node-b/drkms.conf > node-b/node.log 2>&1 &
PIDB=$!
${NODE} -c node-a/drkms.conf > node-a/node.log 2>&1 &
PIDA=$!
stop_nodes() { kill -TERM ${PIDA} ${PIDB} 2>/dev/null; wait ${PIDA} ${PIDB} 2>/dev/null; }
trap stop_nodes EXIT
wait_state ${PA} sealed 30; check $? "node-a up (sealed)"
wait_state ${PB} sealed 60; check $? "node-b up (sealed copy)"
${CTL} $(opt op1 ${PA}) unseal --share=${testDIR}/shares/share-1.drks --passphrase-fd=3 3< <(sed -n 1p init.pass) >>${logFILE} 2>&1
${CTL} $(opt op2 ${PA}) unseal --share=${testDIR}/shares/share-3.drks --passphrase-fd=3 3< <(sed -n 3p init.pass) >out.txt 2>&1
grep -q "^unsealed" out.txt; check $? "node-a unsealed (node-b stays sealed, for the failover tests)"
${CTL} $(opt op1 ${PA}) kek create prod/app >>${logFILE} 2>&1; check $? "kek create prod/app"
printf 'kek prod/*\nop wrap\nop unwrap\ncontext fcrypt/2026102 file=\nsource 127.0.0.1\nrate 1000\n' > fcrypt.policy
gated op1 op2 policy set fcrypt --file=${testDIR}/fcrypt.policy; check $? "policy fcrypt (wrap and unwrap, context fcrypt/2026102 file=)"
printf 'kek prod/*\nop wrap\nop unwrap\ncontext other/\nsource 127.0.0.1\nrate 1000\n' > other.policy
gated op1 op3 policy set other --file=${testDIR}/other.policy; check $? "policy other (context other/)"
gated op1 op2 client add --cert-file=${C}/client1.crt --policy=fcrypt; check $? "client1 enrolled with policy fcrypt"
gated op1 op3 client add --cert-file=${C}/client2.crt --policy=other; check $? "client2 enrolled with policy other"
sleep 3 # Enrollments reach node-b by replication

mkconf() { # file client nodes [extra line]
    printf 'nodes %s\nca %s\ncert %s\nkey %s\ntimeout 5\nfips %s\n' "$3" ${C}/ca.crt ${C}/$2.crt ${C}/$2.key ${FON} > $1
    [ "$4" != "" ] && printf '%s\n' "$4" >> $1
}
mkconf client.conf client1 "127.0.0.1:${DEAD},127.0.0.1:${PB},127.0.0.1:${PA}"
mkconf client2.conf client2 "127.0.0.1:${PA}"
mkconf none.conf client1 "127.0.0.1:${DEAD},127.0.0.1:${DEAD2}"
mkconf sealed.conf client1 "127.0.0.1:${PB}"
FPA=$(openssl x509 -in ${C}/node-a.crt -noout -fingerprint -sha256 | cut -d= -f2)
FPB=$(openssl x509 -in ${C}/node-b.crt -noout -fingerprint -sha256 | cut -d= -f2)
mkconf pin-ok.conf client1 "127.0.0.1:${PA}" "pin 127.0.0.1:${PA} ${FPA}"
mkconf pin-bad.conf client1 "127.0.0.1:${PA}" "pin 127.0.0.1:${PA} ${FPB}"
cp ${C}/client1.key loose.key; chmod 644 loose.key
sed "s#^key .*#key ${testDIR}/loose.key#" client.conf > loose.conf
printf 'nodes 127.0.0.1:%s\nca %s\ncert %s\nkey %s\nbogus 1\n' ${PA} ${C}/ca.crt ${C}/client1.crt ${C}/client1.key > unknown.conf
mkconf fipson.conf client1 "127.0.0.1:${PA}"
sed -i 's/^fips .*/fips on/' fipson.conf

# Slot list and graft helper (test only, reads only the files made here)
cat > slots.py <<'PY'
import sys, struct
def slots(f):
    d = open(f, 'rb').read()
    area_len = struct.unpack_from('<I', d, 36)[0]
    area = d[128:128 + area_len]
    pos, out = 0, []
    while area_len - pos >= 16:
        t, l, nl = struct.unpack_from('<III', area, pos)
        if t == 0: break
        out.append((t, area[pos + 12:pos + 12 + nl].decode(), pos, l))
        pos += l
    return d, area_len, out, pos
if sys.argv[1] == 'list':
    for t, n, p, l in slots(sys.argv[2])[2]: print(t, n)
elif sys.argv[1] == 'graft':   # the KMS slot of src into dst (no MAC fix: refused before that)
    s, _, ss, _ = slots(sys.argv[2])
    d, area_len, ds, end = slots(sys.argv[3])
    t, n, p, l = [x for x in ss if x[0] == 7][0]
    slot = s[128 + p:128 + p + l]
    d = bytearray(d); d[128 + end:128 + end + l] = slot
    open(sys.argv[4], 'wb').write(d)
PY
types() { python3 -I slots.py list $1 | cut -d' ' -f1 | tr '\n' ' '; }
has_kms() { python3 -I slots.py list $1 | grep -q "^7 kms:$2\$"; }

for u in alice; do
    openssl genrsa -out ${u}.pem 3072 >/dev/null 2>&1
    openssl rsa -in ${u}.pem -pubout -out ${u}.pub >/dev/null 2>&1
    chmod 600 ${u}.pem
done
printf '%s\n' "${PW}" > pw.txt; chmod 600 pw.txt
printf 'Wrong-Pass#2026\n' > bad.txt; chmod 600 bad.txt
head -c 300000 /dev/urandom > data.bin
A="--password-file=pw.txt --non-interactive"
newfile() {
    rm -f $1.enc; cp data.bin $1.bin
    ${FC} ${A} --outfile=$1.enc $1.bin >>${logFILE} 2>&1
}
kmsopens() { # file conf [kek]
    local k="--kms"; [ "$3" != "" ] && k="--kms=$3"
    ${FD} ${k} --kms-config=$2 --non-interactive --stdout $1 2>>${logFILE} | cmp -s - data.bin
}

# ---- client.conf ----
newfile c0
expect 1 "--add-kms-user: an unknown client.conf key is refused" ${FC} ${A} --kms-config=unknown.conf --add-kms-user=prod/app c0.enc
expect 1 "--add-kms-user: a client key other users can read is refused" ${FC} ${A} --kms-config=loose.conf --add-kms-user=prod/app c0.enc
grep -q "chmod 600" err.txt; check $? "and the error says chmod 600"
expect 1 "--add-kms-user: a missing client.conf is refused" ${FC} ${A} --kms-config=${testDIR}/nothing.conf --add-kms-user=prod/app c0.enc
expect 1 "--add-kms-user: a bad KEK name is refused" ${FC} ${A} --kms-config=client.conf --add-kms-user=Prod/App c0.enc
if [ ${FIPS} = 0 ]; then
    expect 1 "client.conf fips on needs fcrypt in FIPS mode" ${FC} ${A} --kms-config=fipson.conf --add-kms-user=prod/app c0.enc
fi
[ "$(types c0.enc)" = "1 " ]; check $? "the file was not changed by the refused adds"

# ---- Add, list, decrypt ----
newfile k1
b=$(sum k1.enc)
expect 0 "--add-kms-user=prod/app (fails over: refused port, sealed node-b, then node-a)" ${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app k1.enc
grep -q "status 4\|sealed" err.txt && grep -q "${DEAD}" err.txt; check $? "the failover notes name the dead port and the sealed node"
has_kms k1.enc prod/app; check $? "the file has slot type 7 kms:prod/app"
rm -f k1.enc.backup-* 2>/dev/null
expect 0 "--list-users (no credential, no server call)" ${FD} --list-users k1.enc
grep -q "Username: kms:prod/app Access: KMS (KEK prod/app version 1, cluster [0-9a-f]\{32\})" out.txt
check $? "--list-users shows the KMS slot, its KEK, version and cluster"
expect 0 "--list-users --json" ${FD} --list-users --json k1.enc
grep -q '"username": "kms:prod/app", "access": "KMS", "quantum_resistant": false, "kek": "prod/app", "kek_version": 1, "cluster_id": "[0-9a-f]\{32\}"' out.txt
check $? "--list-users --json shows the KMS slot"
kmsopens k1.enc client.conf; check $? "fdecrypt --kms opens the file through the key server"
kmsopens k1.enc client.conf prod/app; check $? "fdecrypt --kms=prod/app"
# 12/27/2026: client.conf saved with a UTF-8 byte order mark (Notepad)
printf '\xef\xbb\xbf' > bom.conf; cat client.conf >> bom.conf
kmsopens k1.enc bom.conf; check $? "fdecrypt --kms with a client.conf that starts with a UTF-8 byte order mark"
if [ ${FIPS} = 0 ]; then
    # 12/27/2026: a local settings error is exit 1, not a refusal (2)
    expect 1 "fdecrypt --kms with client.conf fips on outside FIPS mode is a usage error (exit 1)" ${FD} --kms --kms-config=fipson.conf --non-interactive --stdout k1.enc
fi
expect 2 "fdecrypt --kms=prod/none: no such KMS slot (exit 2)" ${FD} --kms=prod/none --kms-config=client.conf --non-interactive --stdout k1.enc
${FD} ${A} --stdout k1.enc 2>>${logFILE} | cmp -s - data.bin; check $? "the password still opens the file"
expect 1 "--add-kms-user twice is refused" ${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app k1.enc
expect 1 "fdecrypt --kms with --password-file is refused" ${FD} --kms --password-file=pw.txt --kms-config=client.conf --stdout k1.enc
expect 2 "fdecrypt --kms on a file with no KMS slot (exit 2)" ${FD} --kms --kms-config=client.conf --non-interactive --stdout c0.enc

# ---- Refusals and failover ----
newfile k2
b=$(sum k2.enc)
expect 2 "--add-kms-user with a wrong password (exit 2)" ${FC} --password-file=bad.txt --non-interactive --kms-config=client.conf --add-kms-user=prod/app k2.enc
expect 2 "--add-kms-user: policy refusal (client2, context other/, status 3, exit 2)" ${FC} ${A} --kms-config=client2.conf --add-kms-user=prod/app k2.enc
grep -q "status 3" err.txt; check $? "the refusal is status 3, no failover"
expect 2 "--add-kms-user: KEK not found (status 5, exit 2)" ${FC} ${A} --kms-config=client.conf --add-kms-user=prod/nothing k2.enc
expect 8 "--add-kms-user: no node answers (exit 8)" ${FC} ${A} --kms-config=none.conf --add-kms-user=prod/app k2.enc
expect 8 "--add-kms-user: only a sealed node (status 4, exit 8)" ${FC} ${A} --kms-config=sealed.conf --add-kms-user=prod/app k2.enc
expect 8 "--add-kms-user: the node certificate does not match its pin (exit 8)" ${FC} ${A} --kms-config=pin-bad.conf --add-kms-user=prod/app k2.enc
[ "$(sum k2.enc)" = "${b}" ]; check $? "the file was not changed by any refused add"
expect 0 "--add-kms-user with the right pin" ${FC} ${A} --kms-config=pin-ok.conf --add-kms-user=prod/app k2.enc
expect 8 "fdecrypt --kms: no node answers (exit 8)" ${FD} --kms --kms-config=none.conf --non-interactive --stdout k2.enc
[ ! -s out.txt ]; check $? "nothing written to stdout"
expect 8 "fdecrypt --kms: only a sealed node (exit 8)" ${FD} --kms --kms-config=sealed.conf --non-interactive --stdout k2.enc
expect 2 "fdecrypt --kms: policy refusal (exit 2)" ${FD} --kms --kms-config=client2.conf --non-interactive --stdout k2.enc
kmsopens k2.enc pin-ok.conf; check $? "fdecrypt --kms with the right pin"

# ---- The context check: a KMS slot copied into another file ----
newfile k3
python3 -I slots.py graft k1.enc k3.enc k3g.enc
has_kms k3g.enc prod/app; check $? "test file with k1's KMS slot grafted into k3"
expect 2 "fdecrypt --kms refuses a slot copied from another file (exit 2)" ${FD} --kms --kms-config=client.conf --non-interactive --stdout k3g.enc
grep -q "context mismatch" err.txt; check $? "refused by the context check, before any server call"
[ ! -s out.txt ]; check $? "nothing written to stdout"

# ---- Break glass: no file is left with KMS as its only way in ----
newfile g1
${FC} ${A} --add-rsa-key=alice.pub --rsa-key-username=alice g1.enc >>${logFILE} 2>&1
${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app g1.enc >>${logFILE} 2>&1
rm -f g1.enc.backup-*
b=$(sum g1.enc)
printf 'password=%s\ndrop-password=yes\nrsa:alice=alice.pub\nkms:prod/app=yes\n' "${PW}" > ri_drop.txt; chmod 600 ri_drop.txt
expect 1 "--rekey refuses drop-password while a KMS slot is kept" ${FC} ${A} --kms-config=client.conf --rekey --rekey-file=ri_drop.txt g1.enc
grep -q "KMS slot needs a password" err.txt; check $? "and says the KMS slot needs the password slot"
[ "$(sum g1.enc)" = "${b}" ]; check $? "the file was not changed"
printf 'password=%s\nrsa:alice=alice.pub\n' "${PW}" > ri_missing.txt; chmod 600 ri_missing.txt
expect 1 "--rekey without a choice for the KMS slot is refused" ${FC} ${A} --kms-config=client.conf --rekey --rekey-file=ri_missing.txt g1.enc
grep -q "kms:prod/app=yes   (or drop-kms:prod/app=yes)" err.txt; check $? "the missing list names kms:prod/app=yes"
printf 'password=%s\nrsa:alice=alice.pub\nkms:prod/app=no\n' "${PW}" > ri_no.txt; chmod 600 ri_no.txt
expect 1 "--rekey: kms:<kek>=no is refused (yes or drop-kms)" ${FC} ${A} --kms-config=client.conf --rekey --rekey-file=ri_no.txt g1.enc
printf 'password=%s\nrsa:alice=alice.pub\nkms:prod/other=yes\n' "${PW}" > ri_other.txt; chmod 600 ri_other.txt
expect 1 "--rekey: a kms: line for a slot the file does not have is refused" ${FC} ${A} --kms-config=client.conf --rekey --rekey-file=ri_other.txt g1.enc
[ "$(sum g1.enc)" = "${b}" ]; check $? "the file was not changed by the refused rekeys"

# ---- Rekey keeps the KMS slot, bound to the new file ID ----
oldid=$(od -An -tx1 -j72 -N16 g1.enc | tr -d ' \n')
printf 'password=%s\nrsa:alice=alice.pub\nkms:prod/app=yes\n' "${PW}" > ri_keep.txt; chmod 600 ri_keep.txt
expect 0 "--rekey with kms:prod/app=yes" ${FC} ${A} --kms-config=client.conf --rekey --rekey-file=ri_keep.txt g1.enc
grep -q "kept KMS slot kms:prod/app" err.txt; check $? "the rekey reports the kept KMS slot"
newid=$(od -An -tx1 -j72 -N16 g1.enc | tr -d ' \n')
[ "${oldid}" != "${newid}" ]; check $? "the rekey gave the file a new ID"
kmsopens g1.enc client.conf; check $? "fdecrypt --kms opens the rekeyed file (blob bound to the new file ID)"
${FD} ${A} --stdout g1.enc 2>>${logFILE} | cmp -s - data.bin; check $? "the password opens the rekeyed file"
${FD} --rsa-key=alice.pem --rsa-key-username=alice --non-interactive --stdout g1.enc 2>>${logFILE} | cmp -s - data.bin
check $? "the RSA user opens the rekeyed file"
${FD} --kms --kms-config=client.conf --non-interactive --stdout g1.backup-*.enc 2>>${logFILE} | cmp -s - data.bin
check $? "the backup copy still opens through its own (old) KMS slot"
rm -f g1.backup-*.enc
printf 'password=%s\nrsa:alice=alice.pub\nkms:prod/app=yes\n' "${PW}" > ri_keep.txt
expect 8 "--rekey with no KMS node answering (exit 8)" ${FC} ${A} --kms-config=none.conf --rekey --rekey-file=ri_keep.txt g1.enc
newid2=$(od -An -tx1 -j72 -N16 g1.enc | tr -d ' \n')
[ "${newid}" = "${newid2}" ]; check $? "the file was not changed"
expect 0 "--rekey --dry-run with kms:prod/app=yes" ${FC} ${A} --kms-config=client.conf --dry-run --rekey --rekey-file=ri_keep.txt g1.enc
printf 'password=%s\nrsa:alice=alice.pub\ndrop-kms:prod/app=yes\n' "${PW}" > ri_dropkms.txt; chmod 600 ri_dropkms.txt
expect 0 "--rekey with drop-kms:prod/app=yes" ${FC} ${A} --rekey --rekey-file=ri_dropkms.txt g1.enc
! has_kms g1.enc prod/app; check $? "the KMS slot was dropped"
rm -f g1.backup-*.enc

# ---- Remove ----
newfile r1
${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app r1.enc >>${logFILE} 2>&1
rm -f r1.enc.backup-*
expect 0 "--remove-user=kms:prod/app --dry-run" ${FC} ${A} --dry-run --remove-user=kms:prod/app r1.enc
has_kms r1.enc prod/app; check $? "the dry run kept the KMS slot"
expect 0 "--remove-user=kms:prod/app" ${FC} ${A} --remove-user=kms:prod/app r1.enc
! has_kms r1.enc prod/app; check $? "the KMS slot was removed"
expect 2 "fdecrypt --kms after the remove (exit 2)" ${FD} --kms --kms-config=client.conf --non-interactive --stdout r1.enc
${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app r1.enc >>${logFILE} 2>&1
expect 0 "--remove-user=prod/app --remove-user-type=kms" ${FC} ${A} --remove-user=kms:prod/app --remove-user-type=kms r1.enc
expect 3 "--remove-user=kms:prod/app when there is none (exit 3)" ${FC} ${A} --remove-user=kms:prod/app r1.enc
rm -f r1.backup-*.enc

# ---- Access log ----
newfile l1
${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app --access-log=${testDIR}/access.log l1.enc >>${logFILE} 2>&1
${FD} --kms --kms-config=client.conf --non-interactive --access-log=${testDIR}/access.log --stdout l1.enc >/dev/null 2>>${logFILE}
grep -q "action=add-user.*slot=kms:prod/app\|slot=kms:prod/app.*action=add-user" access.log; check $? "access log: add-user kms:prod/app"
grep -q "auth=kms.*slot=kms:prod/app.*action=open\|auth=kms" access.log; check $? "access log: open with auth=kms"
! grep -q "kms-test-share" access.log node-a/audit.log node-b/audit.log node-a/node.log; check $? "no share passphrase in the logs"

# ---- Old releases ----
for d in "$@"; do
    ofc=${d}/fcrypt; ofd=${d}/fdecrypt
    if [ ! -x ${ofc} ] || [ ! -x ${ofd} ]; then fail "old build ${d}: no fcrypt and fdecrypt"; continue; fi
    ov=$(${ofc} --version 2>&1 | grep -o '20[0-9][0-9]\.[0-9]*' | head -1)
    newfile o1
    ${FC} ${A} --kms-config=client.conf --add-kms-user=prod/app o1.enc >>${logFILE} 2>&1
    ${FC} ${A} --add-rsa-key=alice.pub --rsa-key-username=alice o1.enc >>${logFILE} 2>&1
    rm -f o1.enc.backup-*
    ${ofd} --password-file=pw.txt --non-interactive --stdout o1.enc 2>>${logFILE} | cmp -s - data.bin
    check $? "${ov} fdecrypt opens a file with a KMS slot with the password"
    printf 'password=%s\nrsa:alice=alice.pub\n' "${PW}" | ${ofc} --password-file=pw.txt --non-interactive --rekey o1.enc >>${logFILE} 2>&1
    orc=$?
    if [ ${orc} = 0 ] && ! has_kms o1.enc prod/app; then
	pass "${ov} --rekey drops the KMS slot (README: upgrade every computer that rekeys first)"
    elif has_kms o1.enc prod/app; then
	pass "${ov} --rekey kept the KMS slot or refused (exit ${orc})"
    else
	fail "${ov} --rekey (exit ${orc})"
    fi
    ${FD} ${A} --stdout o1.enc 2>>${logFILE} | cmp -s - data.bin; check $? "the file still opens with the password after the ${ov} rekey"
    rm -f o1.backup-*.enc
done

stop_nodes
trap - EXIT
echo "" | tee -a ${logFILE}
echo "${passed} passed, ${failed} failed" | tee -a ${logFILE}
echo "Logged output to: ${logFILE}"
if [ ${failed} -ne 0 ]; then exit 1; fi
exit 0
