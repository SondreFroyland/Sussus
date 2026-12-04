#!/bin/sh
# Read-only state for lab_state(): key names, the store revision (any write moves it),
# the key versions, the auth store state and the users. No values are printed.
. /lab/lib.sh
admin get "" --prefix --keys-only | grep -v '^$'
admin get "" --prefix --keys-only -w fields | grep -E '^"(Revision|Count|Key|ModRevision|Version)"'
admin auth status
admin user list
