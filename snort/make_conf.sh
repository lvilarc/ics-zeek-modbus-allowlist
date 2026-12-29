#!/bin/sh
# Build snort.conf from the Snort package's default configuration by applying
# the steps of practical class 7: testbed HOME_NET, all default rule sets
# disabled, arpspoof preprocessor for the HMI and the PLC, the preprocessor
# rules of the Snort 2.9.20 source (preproc_rules/preprocessor.rules), and the
# DigitalBond Quickdraw modbus.rules and modicon.rules with the class's variables.
# usage (inside the a2-snort image): make_conf.sh > snort.conf
sed -e 's|^ipvar HOME_NET any|ipvar HOME_NET 172.27.224.0/24|' \
    -e 's|^include \$RULE_PATH/|# include $RULE_PATH/|' \
    -e 's|^output |# output |' \
    -e 's|^# preprocessor arpspoof$|preprocessor arpspoof|' \
    -e 's|^# preprocessor arpspoof_detect_host: 192.168.40.1 f0:0f:00:f0:0f:00|preprocessor arpspoof_detect_host: 172.27.224.10 00:0c:29:4d:dc:22\npreprocessor arpspoof_detect_host: 172.27.224.250 00:80:f4:09:51:3b|' \
    -e 's|^# include \$PREPROC_RULE_PATH/preprocessor.rules|include /rules/preprocessor.rules|' \
    -e 's|^# Step #8: Customize your preprocessor and decoder alerts|include /rules/modbus.rules\ninclude /rules/modicon.rules\n\n&|' \
    /etc/snort/snort.conf |
sed '/^ipvar HOME_NET 172/a ipvar MODICON_CLIENT [172.27.224.10/32]\nipvar MODBUS_CLIENT [172.27.224.10/32,172.27.224.251/32]\nipvar MODBUS_SERVER [172.27.224.250/32]'
