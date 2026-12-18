#!/bin/sh
# métricas (si se caen, la web sigue funcionando) + nginx
( while true; do node /srv/stats.js; sleep 3; done ) &
exec nginx -g 'daemon off;'
