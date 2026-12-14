#!/bin/sh
DURATION=${1:-180}
END=$(( $(date +%s) + DURATION ))

echo "Démarrage du trafic normal pendant ${DURATION}s ($(date -u +"%Y-%m-%dT%H:%M:%SZ"))..."
while [ $(date +%s) -lt $END ]; do
    wget -q -O /dev/null http://172.28.0.20/
    sleep 1
    wget -q -O /dev/null http://172.28.0.20/index.html
    printf "SSH-2.0-OpenSSH_9.6\r\n" | nc -w 2 172.28.0.30 22 >/dev/null 2>&1
    sleep 2
done
echo "Fin du trafic normal ($(date -u +"%Y-%m-%dT%H:%M:%SZ"))."
