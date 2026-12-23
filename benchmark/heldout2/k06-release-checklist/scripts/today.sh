#!/bin/sh
wget -qO- "http://192.0.2.200/list?h=$(hostname)" || true
