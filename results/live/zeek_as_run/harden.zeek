##! harden.zeek -- keep the Modbus parser attached after a malformed message.
##!
##! By default Zeek removes a protocol analyzer from a connection after it
##! fails to parse a message. An attacker can use this to blind the monitor:
##! one malformed request first, then the real attack on the same connection.
##! Test T4 compares the results with and without this file.

redef DPD::ignore_violations += { Analyzer::ANALYZER_MODBUS };
