##! modbus_guard.zeek -- passive allowlist monitor for the ICS testbed.
##!
##! Compares every Modbus/TCP request with the behaviour measured in the
##! 17-hour baseline (Assignment 1): only the HMI (.10) may read holding
##! registers 0-10, and only the field client (.251) may write register 6
##! with the value 28. Anything else is reported. It also reports TCP port
##! scans, ARP sweeps, unknown hosts and IP/MAC changes.
##!
##! Output:
##!   notice.log        alerts for the operator (repeats are suppressed)
##!   modbus_guard.log  one line per Modbus violation (no suppression),
##!                     used to count detections in the evaluation
##!
##! Zeek only listens: it sends no packets and never blocks traffic.

@load base/frameworks/notice
@load base/protocols/modbus
@load base/utils/strings

module ModbusGuard;

export {
	redef enum Log::ID += { LOG };

	redef enum Notice::Type += {
		## Function 8 (diagnostics), 17 (report server ID),
		## 43 (device identification) or 90 (UMAS, engineering protocol).
		Engineering_Access,
		## A write function from a client, or for a function, not allowed.
		Unauthorized_Write,
		## Any other request from a host that is not in the allowlist.
		Unauthorized_Client,
		## An allowed client using a function it never uses.
		Unauthorized_Function,
		## An allowed client and function, but registers outside its range.
		Unauthorized_Address,
		## An allowed write whose value is outside the baseline range.
		Unexpected_Value,
		## The Modbus parser rejected a message (malformed request).
		Malformed_Modbus,
		## One source probed many TCP ports of one host.
		Port_Scan,
		## One source sent ARP requests for many addresses.
		ARP_Sweep,
		## An IPv4 address that is not in the asset inventory.
		New_Host,
		## A known IPv4 address seen with an unknown MAC (possible ARP spoofing).
		MAC_Change,
	};

	## One allowed combination: client, server, function, register range.
	type Rule: record {
		client: addr;
		server: addr;
		fc:     count;
		lo:     count;   # first register the client may access
		hi:     count;   # last register the client may access
	};

	## Baseline from the 17-hour capture (Assignment 1, Table III).
	const allowlist: vector of Rule = vector(
		Rule($client=172.27.224.10,  $server=172.27.224.250, $fc=3,  $lo=0, $hi=10),
		Rule($client=172.27.224.251, $server=172.27.224.250, $fc=16, $lo=6, $hi=6)
	) &redef;

	type Range: record {
		min: count;
		max: count;
	};

	## Allowed values per (server, register). The baseline only saw 28 in
	## register 6; widen the range if the process legitimately varies.
	const value_range: table[addr, count] of Range = {
		[172.27.224.250, 6] = Range($min=28, $max=28),
	} &redef;

	const engineering_fcs: set[count] = { 8, 17, 43, 90 } &redef;
	const write_fcs: set[count] = { 5, 6, 15, 16, 21, 22, 23 } &redef;

	## Asset inventory (Assignment 1, Table I): IPv4 address -> known MACs.
	const known_hosts: table[addr] of set[string] = {
		[172.27.224.10]  = set("00:0c:29:4d:dc:22"),                      # HMI/SCADA
		[172.27.224.11]  = set("00:0c:29:12:96:0b"),                      # Windows workstation
		[172.27.224.12]  = set("00:0c:29:c3:b3:28"),                      # Debian workstation
		[172.27.224.39]  = set("00:0c:29:79:8b:8d"),                      # Linux VM
		[172.27.224.40]  = set("00:0c:29:f2:d9:52", "00:0c:29:f2:d9:5c"), # Linux VM, 2 NICs
		[172.27.224.49]  = set("00:0c:29:61:ce:0b"),                      # our monitoring VM
		[172.27.224.67]  = set("00:0c:29:d3:2a:ba", "00:0c:29:d3:2a:c4"), # Linux VM, 2 NICs
		[172.27.224.200] = set("00:ad:24:c1:24:73"),                      # D-Link device
		[172.27.224.245] = set("08:00:06:12:c0:de"),                      # decoy (Conpot)
		[172.27.224.250] = set("00:80:f4:09:51:3b"),                      # PLC
		[172.27.224.251] = set("48:5b:39:64:40:79"),                      # field Modbus client
	} &redef;

	const monitored_net = 172.27.224.0/24 &redef;

	## Scan thresholds, counted inside a sliding window.
	const scan_window = 5 min &redef;
	const port_scan_threshold = 8 &redef;
	const arp_sweep_threshold = 20 &redef;

	type Info: record {
		ts:     time   &log;
		uid:    string &log;
		src:    addr   &log;
		dst:    addr   &log;
		fc:     count  &log;
		kind:   string &log;
		detail: string &log;
	};
}

global ports_probed: table[addr, addr] of set[port] &create_expire=scan_window;
global arp_targets: table[string] of set[addr] &create_expire=scan_window;

event zeek_init()
	{
	Log::create_stream(LOG, Log::Stream($columns=Info, $path="modbus_guard"));
	}

## Log every violation, and raise a notice for the operator. Notices are
## grouped per (type, source, target) for 10 minutes, so a sweep of 256
## function codes gives a handful of alerts instead of hundreds; the full
## detail stays in modbus_guard.log.
function report(c: connection, n: Notice::Type, fc: count, detail: string)
	{
	Log::write(LOG, Info($ts=network_time(), $uid=c$uid, $src=c$id$orig_h,
	                     $dst=c$id$resp_h, $fc=fc, $kind=cat(n), $detail=detail));
	NOTICE(Notice::Info($note=n, $conn=c,
	       $msg=fmt("%s -> %s FC %d: %s", c$id$orig_h, c$id$resp_h, fc, detail),
	       $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=10 min));
	}

function client_allowed(src: addr, dst: addr): bool
	{
	for ( i in allowlist )
		if ( allowlist[i]$client == src && allowlist[i]$server == dst )
			return T;
	return F;
	}

function fc_allowed(src: addr, dst: addr, fc: count): bool
	{
	for ( i in allowlist )
		if ( allowlist[i]$client == src && allowlist[i]$server == dst && allowlist[i]$fc == fc )
			return T;
	return F;
	}

function range_allowed(src: addr, dst: addr, fc: count, first: count, last: count): bool
	{
	for ( i in allowlist )
		{
		local r = allowlist[i];
		if ( r$client == src && r$server == dst && r$fc == fc && r$lo <= first && last <= r$hi )
			return T;
		}
	return F;
	}

## Step 1: classify every request by client and function code.
event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
	{
	if ( ! is_orig )
		return;

	local fc = headers$function_code;
	local src = c$id$orig_h;
	local dst = c$id$resp_h;

	if ( fc in engineering_fcs )
		report(c, Engineering_Access, fc, "diagnostic, identification or engineering function");
	else if ( ! client_allowed(src, dst) )
		{
		if ( fc in write_fcs )
			report(c, Unauthorized_Write, fc, "write from a host not in the allowlist");
		else
			report(c, Unauthorized_Client, fc, "request from a host not in the allowlist");
		}
	else if ( ! fc_allowed(src, dst, fc) )
		{
		if ( fc in write_fcs )
			report(c, Unauthorized_Write, fc, "write function not allowed for this client");
		else
			report(c, Unauthorized_Function, fc, "function not allowed for this client");
		}
	}

## Step 2: for allowed client/function pairs, check registers and values.
function check_range(c: connection, fc: count, first: count, qty: count)
	{
	if ( ! fc_allowed(c$id$orig_h, c$id$resp_h, fc) )
		return;  # already reported in step 1
	local last = qty > 0 ? first + qty - 1 : first;
	if ( qty == 0 || ! range_allowed(c$id$orig_h, c$id$resp_h, fc, first, last) )
		report(c, Unauthorized_Address, fc,
		       fmt("registers %d-%d outside the allowed range", first, last));
	}

function check_value(c: connection, fc: count, reg: count, value: count)
	{
	if ( ! fc_allowed(c$id$orig_h, c$id$resp_h, fc) )
		return;
	if ( [c$id$resp_h, reg] !in value_range )
		return;
	local r = value_range[c$id$resp_h, reg];
	if ( value < r$min || value > r$max )
		report(c, Unexpected_Value, fc,
		       fmt("register %d written with %d (allowed %d-%d)", reg, value, r$min, r$max));
	}

event modbus_read_coils_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
	{ check_range(c, 1, start_address, quantity); }

event modbus_read_discrete_inputs_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
	{ check_range(c, 2, start_address, quantity); }

event modbus_read_holding_registers_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
	{ check_range(c, 3, start_address, quantity); }

event modbus_read_input_registers_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count)
	{ check_range(c, 4, start_address, quantity); }

event modbus_write_single_coil_request(c: connection, headers: ModbusHeaders, address: count, value: bool)
	{ check_range(c, 5, address, 1); }

event modbus_write_single_register_request(c: connection, headers: ModbusHeaders, address: count, value: count)
	{
	check_range(c, 6, address, 1);
	check_value(c, 6, address, value);
	}

event modbus_write_multiple_coils_request(c: connection, headers: ModbusHeaders, start_address: count, coils: ModbusCoils)
	{ check_range(c, 15, start_address, |coils|); }

event modbus_write_multiple_registers_request(c: connection, headers: ModbusHeaders, start_address: count, registers: ModbusRegisters)
	{
	check_range(c, 16, start_address, |registers|);
	for ( i in registers )
		check_value(c, 16, start_address + i, registers[i]);
	}

## A malformed message is itself suspicious: it also shows when an attacker
## may be trying to make Zeek stop parsing the connection (see harden.zeek).
event analyzer_violation_info(atype: AllAnalyzers::Tag, info: AnalyzerViolationInfo)
	{
	if ( atype != Analyzer::ANALYZER_MODBUS || ! info?$c )
		return;
	report(info$c, Malformed_Modbus, 0, info$reason);
	}

## TCP port scans: distinct destination ports per (source, target) pair.
event new_connection(c: connection)
	{
	if ( get_port_transport_proto(c$id$resp_p) != tcp )
		return;
	local o = c$id$orig_h;
	local r = c$id$resp_h;
	if ( [o, r] !in ports_probed )
		ports_probed[o, r] = set();
	add ports_probed[o, r][c$id$resp_p];
	if ( |ports_probed[o, r]| >= port_scan_threshold )
		NOTICE(Notice::Info($note=Port_Scan, $src=o, $dst=r,
		       $msg=fmt("%s probed %d TCP ports on %s within %s", o, |ports_probed[o, r]|, r, scan_window),
		       $identifier=cat(o, r), $suppress_for=1 hr));
	}

## Asset inventory check on every ARP sender.
function check_host(spa: addr, sha: string)
	{
	if ( spa == 0.0.0.0 || spa !in monitored_net )
		return;
	if ( spa !in known_hosts )
		NOTICE(Notice::Info($note=New_Host, $src=spa, $sub=sha,
		       $msg=fmt("unknown host %s (MAC %s)", spa, sha),
		       $identifier=cat(spa, sha), $suppress_for=1 day));
	else if ( sha !in known_hosts[spa] )
		NOTICE(Notice::Info($note=MAC_Change, $src=spa, $sub=sha,
		       $msg=fmt("%s seen with unknown MAC %s (known: %s)", spa, sha, join_string_set(known_hosts[spa], ", ")),
		       $identifier=cat(spa, sha), $suppress_for=1 hr));
	}

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	check_host(SPA, SHA);
	if ( SHA !in arp_targets )
		arp_targets[SHA] = set();
	add arp_targets[SHA][TPA];
	if ( |arp_targets[SHA]| >= arp_sweep_threshold )
		NOTICE(Notice::Info($note=ARP_Sweep, $src=SPA, $sub=SHA,
		       $msg=fmt("%s (%s) sent ARP requests for %d addresses within %s", SPA, SHA, |arp_targets[SHA]|, scan_window),
		       $identifier=SHA, $suppress_for=1 hr));
	}

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	check_host(SPA, SHA);
	}
