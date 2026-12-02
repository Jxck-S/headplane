#!/bin/sh
# Boot/start script for appc-tsd (pfSense runs /usr/local/etc/rc.d/*.sh at boot)
PID=/var/run/appc-tsd.pid
case "$1" in
  start)
    cp /usr/local/share/appc/appchook.py /var/unbound/appchook.py
    cp /usr/local/share/appc/appc.json /var/unbound/appc.json
    [ -f $PID ] && kill -0 "$(cat $PID)" 2>/dev/null && exit 0
    /usr/sbin/daemon -r -P $PID -f /usr/local/sbin/appc-tsd.py ;;
  stop)
    [ -f $PID ] && kill "$(cat $PID)" ; rm -f $PID ;;
  restart) $0 stop; sleep 1; $0 start ;;
esac
