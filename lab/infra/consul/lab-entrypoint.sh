#!/bin/sh
# Plant the lab data in the background, then start the agent the image's way.
/lab/plant.sh &
exec /usr/local/bin/docker-entrypoint.sh agent
