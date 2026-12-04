#!/bin/bash
# Plant the lab data in the background, then start CouchDB the image's way.
set -e
/lab/plant.sh &
exec /docker-entrypoint.sh "$@"
