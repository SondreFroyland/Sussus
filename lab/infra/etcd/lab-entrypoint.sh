#!/bin/sh
# Plant the lab data in the background (plant.sh), then run etcd as PID 1.
# Single member; the peer port listens on loopback only. The client port is plain
# HTTP without --client-cert-auth on purpose: that is the weakness under test.
/lab/plant.sh &
exec etcd --name lab --data-dir /var/lib/etcd \
    --listen-client-urls http://0.0.0.0:2379 \
    --advertise-client-urls http://127.0.0.1:2379 \
    --listen-peer-urls http://127.0.0.1:2380 \
    --initial-advertise-peer-urls http://127.0.0.1:2380 \
    --initial-cluster lab=http://127.0.0.1:2380
