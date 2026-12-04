/*
 * Firewall → IDS alerts → click a SID: what this signature is about.
 *
 * GET /api/sdn/ids/rule?sid=N — the installed rule, parsed.
 * GET /api/sdn/ids/cve?id=CVE-… — NVD record + EPSS score of a referenced CVE
 * (fetched by the server, cached a week).
 * Everything else (plain-language explanations, what was seen here, what to
 * do) is built here from the rule and the alerts already on the page.
 *
 * window.fwIDSRulePopup(sid, ctx) — ctx (all optional):
 *   group      the alert group clicked (for the advice and the buttons)
 *   alerts     every alert group with this SID in the loaded period
 *   hours      that period
 *   nameOf     ip → inside name
 *   onBlock / onSuppress (group)  admin actions, already wired on the page
 *   suppressed this signature is already suppressed
 */
(function () {
  'use strict';

  const F = () => window.sdnFW;
  const E = s => F().E(s);
  const I = (n, s) => F().icon(n, s || 14);

  // ── plain-language knowledge ───────────────────────────────────────────
  // Rule families: the word after the vendor prefix of the message
  // ("ET SCAN …", "GPL ATTACK_RESPONSE …").
  const FAMILY = {
    ACTIVEX: ['ActiveX', 'Attacks on ActiveX controls of the old Internet Explorer. Mostly historic: modern browsers do not run ActiveX.', 'client'],
    ADWARE_PUP: ['Adware / unwanted program', 'Traffic from adware or a "potentially unwanted program" (toolbars, bundled installers, fake optimizers) phoning home. Annoying and privacy-invasive more than dangerous.', 'inside'],
    ATTACK_RESPONSE: ['Attack response', 'Signs that an attack <b>worked</b>: a server answering with command output (the result of <code>id</code> or <code>whoami</code>), the content of <code>/etc/passwd</code>, a directory listing or a webshell page. Treat it seriously: it is no longer only an attempt.', 'serious'],
    BOTCC: ['Botnet command & control', 'An address on a list of known botnet command-and-control servers (abuse.ch, Shadowserver and others). Talking to one from inside usually means an infected device.', 'inside'],
    'BOTCC.PORTGROUPED': ['Botnet command & control', 'An address on a list of known botnet command-and-control servers, grouped by port. Talking to one from inside usually means an infected device.', 'inside'],
    CHAT: ['Chat', 'Chat and messaging protocols (IRC, Jabber, messaging apps). Mostly legitimate; IRC is also an old botnet control channel.', 'policy'],
    CINS: ['Poor-reputation address', 'The address is on the <b>CINS Army</b> list (Collective Intelligence Network Security): it was recently seen attacking other sensors on the Internet. This alert is about <i>who</i> is talking, not <i>what</i> was sent: no attack content was inspected.', 'reputation'],
    CIARMY: ['Poor-reputation address', 'The address is on the <b>CINS Army</b> list: it was recently seen attacking other sensors on the Internet. Reputation only: no attack content was inspected.', 'reputation'],
    COINMINING: ['Crypto mining', 'Connections to cryptocurrency mining pools (Stratum protocol, pool domains). Unexpected mining on a server or VM usually means it was compromised and its CPU is being stolen.', 'inside'],
    COMPROMISED: ['Known hostile host', 'The address is on the Emerging Threats list of known compromised or hostile hosts. Reputation only: no attack content was inspected.', 'reputation'],
    CURRENT_EVENTS: ['Current campaign', 'Signatures for active, recent campaigns: phishing kits, exploit waves, malware distribution seen in the wild in the last weeks or months.', 'serious'],
    DELETED: ['Retired signature', 'A signature Emerging Threats has retired; kept for history.', 'policy'],
    DNS: ['DNS', 'Suspicious DNS activity: lookups of known-bad or newly seen domains, unusual top-level domains, DNS tunnelling, or malformed queries and answers.', 'inside'],
    DOS: ['Denial of service', 'Denial-of-service tools and patterns, and probes for services that can be abused to amplify attacks (memcached, NTP monlist, SSDP, CLDAP, DNS ANY).', 'dos'],
    DROP: ['Spamhaus DROP list', 'The address belongs to a network on the <b>Spamhaus DROP</b> list ("Don\'t Route Or Peer"): netblocks hijacked or run by criminals. No legitimate traffic is expected from them. Reputation only.', 'reputation'],
    DSHIELD: ['DShield top attacker', 'The address is on the <b>DShield</b> (SANS Internet Storm Center) list of the most active attacking networks. Reputation only.', 'reputation'],
    DYN_DNS: ['Dynamic DNS', 'A lookup of a dynamic-DNS name (no-ip, duckdns, …). Legitimate for home servers, but also popular with malware for its command servers.', 'policy'],
    EXPLOIT: ['Exploit attempt', 'An attempt to exploit a <b>specific vulnerability</b> in a service, appliance or device. Usually automated: bots try every known exploit on every address. It matters if the targeted software runs on the destination and is not patched.', 'exploit'],
    EXPLOIT_KIT: ['Exploit kit', 'Browser exploit kits: landing pages and payloads that try several browser and plug-in exploits on a visitor.', 'inside'],
    FILE_SHARING: ['File sharing', 'Peer-to-peer and file-sharing traffic (BitTorrent, eDonkey, …).', 'policy'],
    FTP: ['FTP', 'FTP protocol events: logins, suspicious commands, known FTP server exploits.', 'exploit'],
    GAMES: ['Games', 'Game clients and game platforms (Steam, Battle.net, …). Legitimate on a home network.', 'policy'],
    HUNTING: ['Threat hunting', 'Low-confidence <b>hunting</b> signatures: unusual traits that are worth a look but are often benign. Emerging Threats does not mean them to be acted on alone.', 'policy'],
    ICMP: ['ICMP', 'ICMP (ping and network control messages) events: unusual types, sweeps, tunnelling.', 'recon'],
    ICMP_INFO: ['ICMP (informational)', 'Ordinary ICMP messages, logged for information (ping, unreachable, …).', 'policy'],
    IMAP: ['IMAP', 'IMAP mail protocol events: suspicious commands, known server exploits, brute force.', 'exploit'],
    INAPPROPRIATE: ['Inappropriate content', 'Access to adult or otherwise inappropriate content.', 'policy'],
    INFO: ['Informational', 'Something notable but <b>not malicious in itself</b>: a device fetching its public IP address, a download of an executable, a certificate from a free authority, a connection to a file-hosting service. Malware does these things too, which is why they are logged.', 'policy'],
    JA3: ['TLS fingerprint', 'The TLS client fingerprint (JA3) of the connection matches one seen with malware or hacking tools. Fingerprints are shared by many programs: false positives are common.', 'inside'],
    MALWARE: ['Malware', 'Traffic of a <b>known malware family</b>: check-ins to its control server, payload downloads, data theft. When the source is one of your devices, that device is probably infected.', 'inside'],
    MOBILE_MALWARE: ['Mobile malware', 'Traffic of known Android or iOS malware. The source phone or tablet is probably infected.', 'inside'],
    NETBIOS: ['NetBIOS / SMB', 'Windows file-sharing protocols (NetBIOS, SMB): exploits such as EternalBlue, scans and suspicious commands. SMB must never be reachable from the Internet.', 'exploit'],
    P2P: ['Peer-to-peer', 'Peer-to-peer applications (BitTorrent, Skype-like protocols, …).', 'policy'],
    PHISHING: ['Phishing', 'A phishing page, or a password submitted to one. If the source is one of your devices, someone may have typed credentials into a fake site: change that password.', 'inside'],
    POLICY: ['Policy', 'Activity a company policy might forbid, but <b>not an attack</b>: remote-access tools, cloud storage, VPNs, software update checks, crypto wallets, outdated software versions.', 'policy'],
    POP3: ['POP3', 'POP3 mail protocol events: suspicious commands, brute force, server exploits.', 'exploit'],
    RPC: ['RPC', 'Remote procedure call services (portmapper, Sun RPC, DCE/RPC): probes and exploits.', 'exploit'],
    SCADA: ['Industrial control', 'Industrial control protocols (Modbus, DNP3, …): scans and attacks on control systems.', 'exploit'],
    SCAN: ['Reconnaissance / scan', '<b>Reconnaissance</b>: port scanners (Nmap, Masscan, ZMap), vulnerability scanners (Nikto, Nessus, Zgrab), crawlers and password-guessing on SSH, RDP, VNC and similar. This is the constant background noise of the Internet: every public address is scanned many times a day.', 'recon'],
    SHELLCODE: ['Shellcode', 'Machine code (shellcode) inside traffic: the payload part of an exploit. Generic shellcode signatures also hit some compressed or binary data.', 'exploit'],
    SMTP: ['SMTP', 'Mail server (SMTP) events: relay probes, exploits, spam tools.', 'exploit'],
    SNMP: ['SNMP', 'SNMP (network device management) queries and exploits, including probes with default communities like "public".', 'recon'],
    SQL: ['Database', 'Attacks on database servers (MySQL, MS SQL, PostgreSQL, Oracle) exposed to the network, and SQL errors leaking in answers.', 'exploit'],
    TELNET: ['Telnet', 'Telnet logins and attacks. Telnet is the favourite door of IoT botnets (Mirai and descendants).', 'recon'],
    TFTP: ['TFTP', 'TFTP transfers, often used by IoT malware to fetch its payload after an exploit.', 'exploit'],
    TOR: ['Tor', 'The address is a Tor relay or exit node. Tor is legitimate privacy software, also used to hide attacks and malware traffic.', 'reputation'],
    TROJAN: ['Trojan', 'Traffic of a known trojan (older name of the MALWARE family). When the source is one of your devices, that device is probably infected.', 'inside'],
    USER_AGENTS: ['User-Agent', 'An HTTP client identified by its User-Agent header: scripts (curl, Go, Python), tools, or agents known for malware. Often legitimate software.', 'policy'],
    VOIP: ['VoIP', 'Voice-over-IP (SIP) events: scanners such as SIPVicious looking for phone systems to abuse for toll fraud.', 'recon'],
    WEB_CLIENT: ['Web client attack', 'Attacks against web browsers and their plug-ins (malicious pages, documents, scripts).', 'inside'],
    WEB_SERVER: ['Web server attack', 'Generic attacks against web servers: path traversal (<code>../</code>), SQL injection, command injection, file inclusion, webshell access, scanners looking for admin pages and leaked files (<code>.env</code>, <code>.git</code>).', 'exploit'],
    WEB_SPECIFIC_APPS: ['Web application attack', 'An attack on a <b>named web application</b>: a WordPress plug-in, a router or NAS admin page, a CMS, a VPN portal. It only matters if that application runs on the destination.', 'exploit'],
    WORM: ['Worm', 'Self-spreading malware scanning for its next victim.', 'inside'],
  };
  const VENDOR = {
    ET: 'Emerging Threats (Proofpoint) — the free ET Open rule set',
    ETPRO: 'Emerging Threats Pro (Proofpoint)',
    GPL: 'the old Snort community (GPL) rules, maintained by Emerging Threats',
    SURICATA: 'Suricata itself — its protocol decoders',
    '3CORESec': '3CORESec — lists of addresses seen attacking honeypots',
    TGI: 'Travis Green rules (hunting)',
    'PT': 'Positive Technologies (attack detection)',
  };

  // Suricata classtypes, in plain words.
  const CLASS = {
    'attempted-recon': 'Someone tried to learn about your systems (what runs, which versions, which accounts) — the step before an attack.',
    'successful-recon-limited': 'Information about a system leaked to the other side.',
    'successful-recon-largescale': 'A large amount of information leaked to the other side.',
    'attempted-dos': 'An attempt to overload or crash a service.',
    'successful-dos': 'A service may have been overloaded or crashed.',
    'attempted-user': 'An attempt to run code or gain access with the rights of a normal user.',
    'unsuccessful-user': 'A failed attempt to gain user access.',
    'successful-user': 'User-level access may have been gained.',
    'attempted-admin': 'An attempt to take full control (administrator / root) of the target, often by remote code execution.',
    'successful-admin': 'Administrator access may have been gained.',
    'shellcode-detect': 'Executable machine code was seen in the traffic.',
    'trojan-activity': 'Traffic of a trojan / malware program.',
    'web-application-attack': 'An attack on a web application.',
    'web-application-activity': 'Access to a web application known to have vulnerabilities — not necessarily an attack.',
    'misc-attack': 'An attack that fits no narrower class.',
    'misc-activity': 'Activity worth logging that fits no narrower class — often harmless.',
    'bad-unknown': 'Potentially bad traffic, nature not certain.',
    'policy-violation': 'Something a security policy would usually forbid — not necessarily malicious.',
    'protocol-command-decode': 'A notable protocol command was decoded.',
    'network-scan': 'A network scan.',
    'denial-of-service': 'A denial-of-service attack.',
    'non-standard-protocol': 'A non-standard protocol or a protocol anomaly.',
    'default-login-attempt': 'A login attempt with a factory-default username and password.',
    'suspicious-login': 'A login with a suspicious username.',
    'targeted-activity': 'Malicious activity aimed at a specific target.',
    'exploit-kit': 'Exploit kit activity.',
    'external-ip-check': 'A device asked an Internet service for its public IP address (malware does this, so do many legitimate programs).',
    'domain-c2': 'A domain known to be used as a malware command server.',
    'command-and-control': 'Malware talking to its command-and-control server.',
    'pup-activity': 'A potentially unwanted program.',
    'credential-theft': 'Credentials may have been stolen (e.g. submitted to a phishing page).',
    'social-engineering': 'A possible social-engineering attempt (fake page, scam).',
    'coin-mining': 'Cryptocurrency mining.',
    'icmp-event': 'An ICMP event.',
    'string-detect': 'A suspicious string.',
    'unknown': 'Traffic of unknown nature.',
    'not-suspicious': 'Not suspicious traffic, logged for information.',
  };

  // MITRE ATT&CK tactics, in kill-chain order.
  const TACTICS = [
    ['TA0043', 'Reconnaissance', 'Gathering information to plan an attack.'],
    ['TA0042', 'Resource Development', 'Setting up infrastructure (servers, accounts, tools).'],
    ['TA0001', 'Initial Access', 'Getting a first foothold inside a network.'],
    ['TA0002', 'Execution', 'Running attacker-controlled code.'],
    ['TA0003', 'Persistence', 'Keeping the foothold across reboots and changes.'],
    ['TA0004', 'Privilege Escalation', 'Gaining higher rights (root, administrator).'],
    ['TA0005', 'Defense Evasion', 'Avoiding detection.'],
    ['TA0006', 'Credential Access', 'Stealing account names and passwords.'],
    ['TA0007', 'Discovery', 'Exploring the environment from inside.'],
    ['TA0008', 'Lateral Movement', 'Moving to other machines.'],
    ['TA0009', 'Collection', 'Gathering the data of interest.'],
    ['TA0011', 'Command and Control', 'Talking to compromised machines.'],
    ['TA0010', 'Exfiltration', 'Stealing data out of the network.'],
    ['TA0040', 'Impact', 'Disrupting, encrypting or destroying.'],
  ];

  const NETVAR = {
    $HOME_NET: 'your networks', $EXTERNAL_NET: 'the Internet', any: 'any address', $HTTP_SERVERS: 'your web servers', $SMTP_SERVERS: 'your mail servers',
    $SQL_SERVERS: 'your database servers', $DNS_SERVERS: 'your DNS servers', $TELNET_SERVERS: 'your Telnet servers', $AIM_SERVERS: 'AIM servers',
    $DC_SERVERS: 'your domain controllers', $SIP_SERVERS: 'your SIP servers', $MODBUS_CLIENT: 'Modbus clients', $MODBUS_SERVER: 'Modbus servers',
  };
  const PORTVAR = {
    any: 'any port', $HTTP_PORTS: 'web ports (80, 8080, …)', $SHELLCODE_PORTS: 'any port except 80', $ORACLE_PORTS: 'Oracle ports',
    $SSH_PORTS: 'SSH ports', $FILE_DATA_PORTS: 'web and mail ports', $FTP_PORTS: 'FTP ports', $DNP3_PORTS: 'DNP3 ports', $MODBUS_PORTS: 'Modbus ports',
  };
  const WELL_KNOWN = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 135: 'MS RPC', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP',
    161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 502: 'Modbus', 587: 'SMTP submission', 993: 'IMAPS', 995: 'POP3S', 1433: 'MS SQL', 1723: 'PPTP',
    1883: 'MQTT', 1900: 'SSDP', 2323: 'Telnet (alt)', 3306: 'MySQL', 3389: 'RDP', 5060: 'SIP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP (alt)',
    8443: 'HTTPS (alt)', 9200: 'Elasticsearch', 11211: 'memcached', 27017: 'MongoDB' };

  const BUFFER = {
    '': 'the packet payload', 'http.uri': 'the requested URL', 'http.uri.raw': 'the raw requested URL', 'http.method': 'the HTTP method',
    'http.header': 'the HTTP headers', 'http.header.raw': 'the raw HTTP headers', 'http.user_agent': 'the User-Agent header', 'http.host': 'the Host header',
    'http.host.raw': 'the raw Host header', 'http.cookie': 'the cookies', 'http.request_body': 'the request body (posted data)', 'http.response_body': 'the response body',
    'http.stat_code': 'the HTTP status code', 'http.stat_msg': 'the HTTP status message', 'http.request_line': 'the HTTP request line', 'http.response_line': 'the HTTP response line',
    'http.referer': 'the Referer header', 'http.content_type': 'the Content-Type header', 'http.accept': 'the Accept header', 'http.server': 'the Server header',
    'http.location': 'the Location header', 'http.header_names': 'the list of header names', 'http.connection': 'the Connection header',
    'file.data': 'the transferred file or page content', 'dns.query': 'the DNS name looked up', 'tls.sni': 'the TLS server name (SNI)',
    'tls.cert_subject': 'the TLS certificate subject', 'tls.cert_issuer': 'the TLS certificate issuer', 'tls.cert_serial': 'the TLS certificate serial',
    'tls.cert_fingerprint': 'the TLS certificate fingerprint', 'ja3.hash': 'the TLS client fingerprint (JA3)', 'ja3s.hash': 'the TLS server fingerprint (JA3S)',
    'ja4.hash': 'the TLS client fingerprint (JA4)', 'ssh.software': 'the SSH software version', 'ssh.proto': 'the SSH protocol version', 'ssh.hassh': 'the SSH client fingerprint (HASSH)',
    'smb.named_pipe': 'the SMB named pipe', 'smb.share': 'the SMB share', 'base64.data': 'the base64-decoded data', 'quic.sni': 'the QUIC server name',
  };

  // ── helpers ────────────────────────────────────────────────────────────
  const pretty = s => String(s || '').replace(/_/g, ' ');
  const metaDate = s => { const m = /^(\d{4})_(\d{2})_(\d{2})$/.exec(s || ''); return m ? new Date(+m[1], +m[2] - 1, +m[3]).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : pretty(s); };
  // a date-only value ("2021-11-03") is a calendar day, not UTC midnight
  const isoDate = s => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || ''), d = m ? new Date(+m[1], +m[2] - 1, +m[3]) : new Date(s);
    return isNaN(d) ? E(s || '') : E(d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })); };
  const ago = s => {
    const m = /^(\d{4})_(\d{2})_(\d{2})$/.exec(s || '');
    if (!m) return '';
    const y = (Date.now() - new Date(+m[1], +m[2] - 1, +m[3])) / (365.25 * 864e5);
    return y >= 1 ? `${Math.floor(y)} year${y >= 2 ? 's' : ''} ago` : 'this year';
  };
  const ext = (url, label) => `<a href="${E(url)}" target="_blank" rel="noopener noreferrer" class="fw-sig-a">${E(label || url)}${I('external-link', 11)}</a>`;
  const family = msg => {
    const p = String(msg || '').split(/\s+/);
    const vendor = VENDOR[p[0]] ? p[0] : '';
    const fam = vendor && p[1] && FAMILY[p[1].toUpperCase()] ? p[1].toUpperCase() : '';
    return { vendor, fam, title: vendor ? p.slice(fam ? 2 : 1).join(' ') : String(msg || '') };
  };
  const listSize = v => (String(v).match(/,/g) || []).length + 1;
  const netWords = v => {
    if (NETVAR[v]) return NETVAR[v];
    if (/^!\$/.test(v) && NETVAR[v.slice(1)]) return 'anything except ' + NETVAR[v.slice(1)];
    if (/^\[/.test(v)) {
      const n = listSize(v);
      if (n > 4) return `a list of ${F().fmtCount(n)} ${v.includes('/') ? 'networks' : 'addresses'}`;
      return v.slice(1, -1).split(',').map(x => NETVAR[x] || x).join(', ');
    }
    return v;
  };
  const portWords = v => {
    if (PORTVAR[v]) return PORTVAR[v];
    if (/^\d+$/.test(v)) return `port ${v}${WELL_KNOWN[v] ? ' (' + WELL_KNOWN[v] + ')' : ''}`;
    if (/^\[/.test(v)) return 'ports ' + v.slice(1, -1).split(',').slice(0, 8).map(p => p + (WELL_KNOWN[p] ? ' (' + WELL_KNOWN[p] + ')' : '')).join(', ') + (listSize(v) > 8 ? ', …' : '');
    if (/^!/.test(v)) return 'any port except ' + v.slice(1);
    const rg = /^(\d*):(\d*)$/.exec(v);
    if (rg) return rg[2] === '' ? `ports ${rg[1]} and above` : rg[1] === '' ? `ports up to ${rg[2]}` : `ports ${rg[1]}–${rg[2]}`;
    return 'ports ' + v;
  };
  const threshWords = t => {
    const kv = {};
    String(t).split(',').forEach(x => { const [k, v] = x.trim().split(/\s+/); kv[k] = v; });
    const who = { by_src: 'the same source', by_dst: 'the same destination', by_both: 'the same source and destination pair', by_rule: 'all sources together', by_either: 'the same address' }[kv.track] || 'the same source';
    const n = kv.count, s = kv.seconds;
    if (!kv.type) return `Only alerts once ${who} has matched ${n} times within ${s} seconds.`;
    if (kv.type === 'limit') return `At most ${n} alert${n > 1 ? 's' : ''} every ${s} seconds for ${who} — the rest are matched but not logged.`;
    if (kv.type === 'threshold') return `Alerts every ${n}th match within ${s} seconds for ${who}.`;
    return `Alerts once per ${s} seconds for ${who}, after ${n} matches in that time — so one alert stands for at least ${n} attempts.`;
  };
  const flowWords = f => ({
    established: 'on an <b>established</b> connection (after the TCP handshake, so the source address is real, not spoofed)',
    not_established: 'on packets outside an established connection', stateless: 'on any packet, without tracking the connection',
    to_server: 'in the client → server direction', from_client: 'in the client → server direction',
    to_client: 'in the server → client direction (the answer)', from_server: 'in the server → client direction (the answer)',
    only_stream: 'on reassembled stream data', no_stream: 'on single packets', only_frag: 'on reassembled fragments',
  }[f] || E(f));
  const flagWords = f => {
    const base = String(f).split(',')[0];
    const names = { S: 'SYN', A: 'ACK', F: 'FIN', R: 'RST', P: 'PSH', U: 'URG', 0: 'no flag' };
    const set = base.replace(/[+*!]/g, '').split('').map(c => names[c] || c).join('+');
    if (base === 'S') return 'TCP <b>SYN</b> packets only — connection attempts, before any data is exchanged';
    return `TCP packets with flags ${E(set)}`;
  };

  function cvesOf(rule) {
    const out = new Set();
    (rule.refs || []).filter(r => r.type === 'cve').forEach(r => out.add('CVE-' + r.value.replace(/^cve-/i, '')));
    ((rule.meta || {}).cve || []).forEach(v => out.add(v.replace(/_/g, '-').toUpperCase()));
    (String(rule.msg).match(/CVE-\d{4}-\d{4,7}/gi) || []).forEach(v => out.add(v.toUpperCase()));
    return [...out].filter(v => /^CVE-\d{4}-\d{4,7}$/.test(v));
  }

  // ── sections ───────────────────────────────────────────────────────────
  function sevOf(rule, ctx) {
    const s = (ctx.group && ctx.group.severity) || rule.class_prio || 3;
    return s <= 1 ? ['High', 'blk', 'var(--fw-blk)'] : s === 2 ? ['Medium', 'amber', 'var(--accent-warn)'] : ['Low', 'none', 'var(--text-3)'];
  }

  function headerHTML(rule, ctx) {
    const f = family(rule.msg), meta = rule.meta || {}, [sl, sc, color] = sevOf(rule, ctx);
    const etSev = (meta.signature_severity || [])[0];
    const kev = (meta.tag || []).includes('CISA_KEV');
    return `<div class="fw-sig-hero" style="--sig-c:${color}">
      <div class="fw-sig-hero-top"><span class="fw-sevb ${sc}">${sl} severity</span>
        ${f.fam ? `<span class="fw-sig-chip">${E(FAMILY[f.fam][0])}</span>` : ''}
        ${rule.class_desc ? `<span class="fw-sig-chip">${E(rule.class_desc)}</span>` : ''}
        ${kev ? `<span class="fw-sig-chip fw-sig-kev" title="The vulnerability is in CISA's catalog of Known Exploited Vulnerabilities">${I('alert-triangle', 12)}Exploited in the wild</span>` : ''}
        ${rule.enabled ? '' : '<span class="fw-sig-chip" title="Commented out in the installed rules: it no longer raises new alerts">disabled</span>'}</div>
      <h2 class="fw-sig-title">${E(f.title || rule.msg)}</h2>
      <div class="fw-sig-sub"><span class="fw-mono">SID ${E(rule.sid)}</span> · revision ${E(rule.rev || 1)}${f.vendor ? ` · ${E(VENDOR[f.vendor])}` : ''}${etSev ? ` · rated <b>${E(pretty(etSev))}</b>` : ''}</div>
    </div>`;
  }

  function plainHTML(rule) {
    const f = family(rule.msg), parts = [];
    if (f.fam) parts.push(`<p><b>${E(FAMILY[f.fam][0])}.</b> ${FAMILY[f.fam][1]}</p>`);
    else if (f.vendor === 'SURICATA') parts.push('<p><b>Protocol anomaly.</b> Raised by Suricata\'s own protocol decoders: malformed or unusual packets, broken TCP streams, invalid HTTP or TLS. Usually a buggy client, a network glitch or a scanner — rarely an attack by itself.</p>');
    if (rule.classtype) parts.push(`<p><b>Class "${E(rule.class_desc || rule.classtype)}".</b> ${E(CLASS[rule.classtype] || '')}</p>`);
    // the traffic it watches
    const proto = { tcp: 'TCP', udp: 'UDP', icmp: 'ICMP', ip: 'IP', http: 'HTTP', http1: 'HTTP/1', http2: 'HTTP/2', dns: 'DNS', tls: 'TLS', ssh: 'SSH', smb: 'SMB', ftp: 'FTP', smtp: 'SMTP', 'tcp-pkt': 'TCP', 'tcp-stream': 'TCP' }[rule.proto] || String(rule.proto).toUpperCase();
    const both = rule.direction === '<>';
    parts.push(`<p><b>What it watches.</b> ${E(proto)} traffic from <b>${E(netWords(rule.src))}</b>${rule.src_ports !== 'any' ? ` (${E(portWords(rule.src_ports))})` : ''} ${both ? 'and' : 'to'} <b>${E(netWords(rule.dst))}</b>${rule.dst_ports !== 'any' ? ` on <b>${E(portWords(rule.dst_ports))}</b>` : ''}${both ? ', in both directions' : ''}.</p>`);
    return parts.join('');
  }

  function seenHTML(rule, ctx) {
    const list = ctx.alerts || [];
    if (!list.length) return '<p class="fw-sig-muted">Not in the alerts loaded on the page.</p>';
    const total = list.reduce((t, a) => t + (a.count || 0), 0);
    const first = list.reduce((m, a) => (!m || a.first < m ? a.first : m), ''), last = list.reduce((m, a) => (a.last > m ? a.last : m), '');
    const by = key => {
      const m = new Map();
      list.forEach(a => { const k = key(a); if (k) { const e = m.get(k) || { n: 0, a }; e.n += a.count || 0; m.set(k, e); } });
      return [...m.entries()].sort((x, y) => y[1].n - x[1].n);
    };
    const srcs = by(a => a.src), dsts = by(a => a.dst_inside || a.dst);
    const ports = new Set(); list.forEach(a => (a.ports && a.ports.length ? a.ports : [a.dst_port]).forEach(p => p && ports.add(p)));
    const nIn = list.filter(a => a.dir === 'in').length, nOut = list.filter(a => a.dir === 'out').length;
    const closed = list.filter(a => a.dir === 'in' && a.open === false).length;
    const name = ip => { const n = ctx.nameOf && ctx.nameOf(ip); return n ? `${E(n)} <small class="fw-sig-muted fw-mono">${E(ip)}</small>` : `<span class="fw-mono">${E(ip)}</span>`; };
    const bar = (n, max) => `<span class="fw-sig-bar"><i style="width:${Math.max(4, Math.round(n / max * 100))}%"></i></span>`;
    const top = (rows, cc) => rows.slice(0, 5).map(([ip, e]) => `<div class="fw-sig-toprow"><span>${cc && cc(e.a) ? F().flagOf(cc(e.a)) + ' ' : ''}${name(ip)}</span>${bar(e.n, rows[0][1].n)}<b class="fw-mono">${E(F().fmtCount(e.n))}</b></div>`).join('')
      + (rows.length > 5 ? `<div class="fw-sig-muted" style="font-size:12px;margin-top:2px">+ ${rows.length - 5} more</div>` : '');
    const period = ctx.hours ? (ctx.hours < 48 ? `last ${ctx.hours} h` : `last ${ctx.hours / 24} days`) : 'loaded period';
    return `<div class="fw-sig-kpis">
        <div><b>${E(F().fmtCount(total))}</b><span>alerts (${E(period)})</span></div>
        <div><b>${srcs.length}</b><span>source${srcs.length > 1 ? 's' : ''}</span></div>
        <div><b>${dsts.length}</b><span>target${dsts.length > 1 ? 's' : ''}</span></div>
        <div><b>${ports.size}</b><span>port${ports.size > 1 ? 's' : ''}</span></div></div>
      <div class="fw-sig-muted" style="font-size:12px;margin:6px 0 10px">First ${E(F().fmtTime(first))} · last ${E(F().fmtTime(last))}${nIn ? ` · ${nIn} from the Internet` : ''}${nOut ? ` · ${nOut} to the Internet` : ''}${closed ? ` · <b>${closed}</b> of ${nIn} on closed ports (dropped by the firewall)` : ''}</div>
      <div class="fw-sig-two"><div><div class="fw-sig-h4">Top sources</div>${top(srcs, a => a.src_cc)}</div>
        <div><div class="fw-sig-h4">Top targets</div>${top(dsts, a => a.dst_inside ? '' : a.dst_cc)}</div></div>
      ${ports.size ? `<div class="fw-sig-h4" style="margin-top:10px">Ports</div><div class="fw-sig-ports">${[...ports].sort((a, b) => a - b).slice(0, 30).map(p => `<span class="fw-sig-chip fw-mono">${E(p)}${WELL_KNOWN[p] ? ' ' + E(WELL_KNOWN[p]) : ''}</span>`).join('')}${ports.size > 30 ? ' …' : ''}</div>` : ''}`;
  }

  // What to do: from the family, direction, open/closed port and severity.
  function adviceHTML(rule, ctx, cves) {
    const f = family(rule.msg), kind = f.fam ? FAMILY[f.fam][2] : (f.vendor === 'SURICATA' ? 'anomaly' : '');
    const list = ctx.alerts && ctx.alerts.length ? ctx.alerts : (ctx.group ? [ctx.group] : []);
    const anyIn = list.some(a => a.dir === 'in'), anyOpen = list.some(a => a.dir === 'in' && a.open !== false), anyOut = list.some(a => a.dir === 'out' || a.dir === 'internal');
    const kev = (rule.meta && rule.meta.tag || []).includes('CISA_KEV');
    const insideHosts = [...new Set(list.filter(a => a.dir !== 'in').map(a => a.src_inside || a.src))];
    const targets = [...new Set(list.filter(a => a.dir === 'in' && a.open !== false).map(a => (a.dst_inside || a.dst) + (a.dst_port ? ':' + a.dst_port : '')))];
    const items = [];
    let verdict = ['info', 'Worth knowing, no urgent action'];
    const push = (icon, html) => items.push(`<li>${I(icon, 14)}<span>${html}</span></li>`);
    if (['recon', 'reputation'].includes(kind) && anyIn && !anyOpen) {
      verdict = ['ok', 'Nothing to do — the firewall already dropped it'];
      push('shield-check', 'Every hit was on a <b>closed port</b>: no rule lets this traffic in, so it never reached a device. This is Internet background noise.');
      push('eye-off', 'If it clutters the list, <b>suppress</b> the signature, or keep the default filter "Only open ports".');
    } else if (anyIn && anyOpen && ['exploit', 'serious', 'recon', 'reputation', 'dos'].includes(kind)) {
      verdict = kind === 'recon' || kind === 'reputation' ? ['warn', 'Reached a port you expose — check who may use it'] : ['bad', 'Reached a port you expose — make sure the target is not vulnerable'];
      push('alert-triangle', `It reached a port that a forward or allow rule opens${targets.length ? `: <span class="fw-mono">${targets.slice(0, 4).map(E).join(', ')}</span>` : ''}. Suricata only watches: the traffic was <b>not blocked</b>.`);
      if (kind === 'exploit' || kind === 'serious') push('refresh', `Check which software answers on that port and that it is <b>up to date</b>${cves.length ? ` — in particular not vulnerable to ${cves.slice(0, 3).map(E).join(', ')}` : ''}. Automated exploits only succeed against unpatched software.`);
      if (kev) push('alert-triangle', 'The vulnerability is <b>actively exploited</b> (CISA KEV): if the product is in use, patch it now.');
      push('lock', 'If the service does not need to be public, remove the forward, or restrict its source to known addresses or countries.');
      push('x-circle', 'Block the source address if it keeps coming back.');
    } else if (anyOut && ['inside'].includes(kind)) {
      verdict = ['bad', 'An inside device may be infected'];
      push('server', `Look at the inside device${insideHosts.length > 1 ? 's' : ''}${insideHosts.length ? ': <span class="fw-mono">' + insideHosts.slice(0, 4).map(ip => E((ctx.nameOf && ctx.nameOf(ip)) || ip)).join(', ') + '</span>' : ''}. Which program made this connection? Check recent installs, browser extensions, scheduled tasks and running processes.`);
      push('x-circle', 'Block the outside address to cut the connection while you investigate.');
      push('search', 'Run an antivirus / malware scan; isolate the device if the infection is confirmed, then change the passwords used on it.');
    } else if (kind === 'policy') {
      verdict = ['ok', 'Informational — usually legitimate'];
      push('info', 'This flags a kind of traffic, not an attack. If you recognise the program or device doing it, it is expected.');
      push('eye-off', 'Suppress the signature (for everyone or for that one device) if it is normal on your network.');
    } else if (kind === 'anomaly') {
      verdict = ['ok', 'Protocol anomaly — rarely an attack'];
      push('info', 'Malformed traffic, usually from a buggy client, a network glitch or a scanner. Look further only if it comes in large numbers from one inside device.');
    } else {
      push('info', 'Look at the source and target: is this traffic expected between them?');
      if (anyIn) push('x-circle', 'Block the source if it is not someone you know.');
    }
    if ((rule.meta && (rule.meta.confidence || [])[0]) === 'Low') push('info', 'Emerging Threats rates this signature\'s <b>confidence as low</b>: false positives are common.');
    if (!rule.enabled) push('info', 'The signature is <b>disabled</b> in the installed rules (dropped by an update or a rule-set change): no new alerts will come from it.');
    const vi = { ok: 'shield-check', warn: 'alert-triangle', bad: 'alert-triangle', info: 'info' }[verdict[0]];
    return `<div class="fw-sig-verdict ${verdict[0]}">${I(vi, 18)}<b>${E(verdict[1])}</b></div><ul class="fw-sig-todo">${items.join('')}</ul>`;
  }

  function factsHTML(rule) {
    const m = rule.meta || {}, rows = [];
    const add = (k, v, tip) => { if (v) rows.push(`<div class="fw-sig-fact"${tip ? ` title="${E(tip)}"` : ''}><span>${E(k)}</span><b>${v}</b></div>`); };
    const one = k => (m[k] || [])[0];
    add('Severity (Emerging Threats)', E(pretty(one('signature_severity'))), 'How bad Emerging Threats rates a true match: Critical, Major, Minor or Informational');
    add('Confidence', E(pretty(one('confidence'))), 'How likely a match is a true positive');
    add('Attack target', E((m.attack_target || []).map(pretty).join(', ')));
    add('Affected product', E((m.affected_product || []).map(pretty).join(', ')));
    add('Malware family', E((m.malware_family || []).map(pretty).join(', ')));
    add('Deployment', E((m.deployment || []).map(pretty).join(', ')), 'Where Emerging Threats recommends running it');
    add('Performance impact', E(pretty(one('performance_impact'))));
    add('Created', one('created_at') ? `${E(metaDate(one('created_at')))} <small class="fw-sig-muted">${E(ago(one('created_at')))}</small>` : '');
    add('Last updated', one('updated_at') ? `${E(metaDate(one('updated_at')))} <small class="fw-sig-muted">${E(ago(one('updated_at')))}</small>` : '');
    add('Former category', E(pretty(one('former_category'))));
    add('Rule file', `<span class="fw-mono">${E(rule.file)}</span>`);
    const tags = (m.tag || []).filter(t => !/^Description_Generated/.test(t));
    return `<div class="fw-sig-facts">${rows.join('')}</div>${tags.length ? `<div class="fw-sig-ports" style="margin-top:8px">${tags.map(t => `<span class="fw-sig-chip${t === 'CISA_KEV' ? ' fw-sig-kev' : ''}">${E(pretty(t))}</span>`).join('')}</div>` : ''}`;
  }

  function mitreHTML(rule) {
    const m = rule.meta || {};
    const tIds = m.mitre_tactic_id || [], tech = (m.mitre_technique_id || []).map((id, i) => [id, (m.mitre_technique_name || [])[i] || '']);
    if (!tIds.length && !tech.length) return '';
    const techURL = id => 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/';
    return `<div class="fw-sig-chain">${TACTICS.map(([id, name, d]) => `<a href="https://attack.mitre.org/tactics/${id}/" target="_blank" rel="noopener noreferrer" class="${tIds.includes(id) ? 'on' : ''}" title="${E(name + ' — ' + d)}">${E(name)}</a>`).join('')}</div>
      ${TACTICS.filter(t => tIds.includes(t[0])).map(([id, name, d]) => `<p style="margin:8px 0 4px"><b>${E(name)}</b> <span class="fw-mono fw-sig-muted">${E(id)}</span> — ${E(d)}</p>`).join('')}
      ${tech.map(([id, name]) => `<p style="margin:4px 0">Technique ${ext(techURL(id), id + (name ? ' · ' + pretty(name) : ''))}</p>`).join('')}`;
  }

  function detectHTML(rule) {
    const out = [];
    if (rule.flow && rule.flow.length) out.push(`Looks ${rule.flow.map(flowWords).join(', ')}.`);
    if (rule.flags) out.push(flagWords(rule.flags) + '.');
    if (rule.dsize) out.push(`Only packets whose payload size is ${E(rule.dsize)} bytes.`);
    if (rule.itype) out.push(`ICMP type ${E(rule.itype)}${rule.itype === '8' ? ' (echo request — a ping)' : ''}.`);
    if (rule.threshold) out.push(E(threshWords(rule.threshold)));
    if (/^\[/.test(rule.src) && listSize(rule.src) > 4) out.push(`Matches on the <b>source address alone</b> — ${E(F().fmtCount(listSize(rule.src)))} addresses listed in the rule.`);
    if (/^\[/.test(rule.dst) && listSize(rule.dst) > 4) out.push(`Matches on the <b>destination address alone</b> — ${E(F().fmtCount(listSize(rule.dst)))} addresses listed in the rule.`);
    (rule.flowbits || []).forEach(fb => {
      const [op, name] = fb.split(',').map(s => s.trim());
      const w = { set: 'Marks the connection as', isset: 'Only fires when an earlier rule marked the connection as', isnotset: 'Only when the connection is not marked as', noalert: 'Never alerts itself: it only marks connections for other rules', unset: 'Clears the mark', toggle: 'Toggles the mark' }[op];
      if (w) out.push(`${w}${name ? ` <span class="fw-mono">${E(name)}</span>` : ''}.`);
    });
    const kindWords = { content: 'contains', pcre: 'matches the pattern', dataset: 'is in the data set', iprep: 'has the IP reputation', byte_test: 'byte test', byte_jump: 'byte jump', isdataat: 'has data at', urilen: 'URL length' };
    const rows = (rule.matches || []).map(mt => `<tr><td>${E(BUFFER[mt.buffer] || mt.buffer || 'the packet payload')}</td><td>${mt.negated ? '<b>does not</b> ' : ''}${E(kindWords[mt.kind] || mt.kind)}</td>
      <td><code class="fw-sig-code">${E(mt.value)}</code>${mt.nocase ? ' <small class="fw-sig-muted">any case</small>' : ''}</td></tr>`).join('');
    const raw = String(rule.raw || '');
    const shortRaw = raw.length > 3000 ? raw.slice(0, 3000) + ' …' : raw;
    return `${out.length ? `<ul class="fw-sig-list">${out.map(s => `<li>${s}</li>`).join('')}</ul>` : ''}
      ${rows ? `<div class="fw-sig-h4" style="margin-top:8px">It fires when all of these are true</div><div class="fw-tscroll"><table class="fw-table fw-sig-mt"><thead><tr><th>Where</th><th>Test</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table></div>` : ''}
      <details class="fw-sig-raw"><summary>${I('file-text', 13)} Rule source${raw.length > 3000 ? ` <small class="fw-sig-muted">(${E(F().fmtCount(raw.length))} characters, shortened)</small>` : ''}</summary>
        <div class="fw-sig-rawbox"><button type="button" class="fw-icon-btn fw-sig-copy" title="Copy the full rule">${I('copy', 12)}Copy</button><pre>${E(shortRaw)}</pre></div></details>`;
  }

  function refsHTML(rule) {
    const refs = (rule.refs || []).filter(r => r.type !== 'cve');
    if (!refs.length) return '';
    return `<ul class="fw-sig-list fw-sig-refs">${refs.map(r => `<li><span class="fw-sig-chip">${E(r.type)}</span> ${r.url ? ext(r.url, r.value) : `<span class="fw-mono">${E(r.value)}</span>`}</li>`).join('')}</ul>`;
  }

  // ── CVE cards (loaded one by one: the NVD rate-limits) ─────────────────
  const cveCache = {};
  const CVSS_WORDS = {
    attack_vector: { NETWORK: 'from anywhere on the network', ADJACENT_NETWORK: 'from the same local network', ADJACENT: 'from the same local network', LOCAL: 'with local access', PHYSICAL: 'with physical access' },
    attack_complexity: { LOW: 'easy to exploit', HIGH: 'hard to exploit' },
    privileges: { NONE: 'no account needed', LOW: 'needs a basic account', HIGH: 'needs an admin account', SINGLE: 'needs one login', MULTIPLE: 'needs several logins' },
    user_interaction: { NONE: 'no user action needed', REQUIRED: 'a user must click or open something', PASSIVE: 'a user must be present', ACTIVE: 'a user must take an action' },
  };
  const sevColor = s => s >= 9 ? 'var(--fw-blk)' : s >= 7 ? '#ff6b3d' : s >= 4 ? 'var(--accent-warn)' : 'var(--text-3)';
  function cveCardHTML(id, c, err) {
    if (err) return `<div class="fw-sig-cve"><div class="fw-sig-cve-h"><b class="fw-mono">${E(id)}</b><span style="flex:1"></span>${ext('https://nvd.nist.gov/vuln/detail/' + id, 'NVD')}</div><p class="fw-sig-muted" style="margin:6px 0 0">${E(err)} · <a href="#" class="fw-sig-a fw-sig-retry" data-retry="${E(id)}">Try again</a></p></div>`;
    if (!c) return `<div class="fw-sig-cve"><div class="fw-sig-cve-h"><b class="fw-mono">${E(id)}</b><span style="flex:1"></span><span class="fw-sig-muted" style="font-size:12px">loading from the NVD…</span></div></div>`;
    const v = c.cvss;
    const ring = v ? `<div class="fw-sig-ring" style="--p:${v.score * 10};--c:${sevColor(v.score)}"><b>${E(v.score.toFixed(1))}</b><small>${E(v.severity || '')}</small></div>` : '';
    const words = v ? Object.keys(CVSS_WORDS).map(k => v[k] && CVSS_WORDS[k][v[k]] ? `<span class="fw-sig-chip">${E(CVSS_WORDS[k][v[k]])}</span>` : '').join('') : '';
    const cia = v && (v.confidentiality || v.integrity || v.availability) ? `<div class="fw-sig-cia">${[['Confidentiality', v.confidentiality], ['Integrity', v.integrity], ['Availability', v.availability]].map(([k, x]) =>
      `<span title="Impact on ${E(k.toLowerCase())}">${E(k)} <b class="lvl-${E(String(x || '').toLowerCase())}">${E(pretty(x || '—').toLowerCase())}</b></span>`).join('')}</div>` : '';
    const epss = c.epss ? `<div class="fw-sig-epss" title="EPSS (FIRST.org): probability that this vulnerability is exploited in the next 30 days">
        <span>Exploitation probability (EPSS)</span><span class="fw-sig-bar wide"><i style="width:${Math.max(2, c.epss.score * 100)}%;background:${c.epss.score > .5 ? 'var(--fw-blk)' : c.epss.score > .1 ? 'var(--accent-warn)' : 'var(--accent-2)'}"></i></span>
        <b>${E((c.epss.score * 100).toFixed(c.epss.score < .01 ? 2 : 1))}%</b><small class="fw-sig-muted">higher than ${E((Math.floor(c.epss.percentile * 10000) / 100).toFixed(2))}% of all CVEs</small></div>` : '';
    const kev = c.kev ? `<div class="fw-sig-kevbox">${I('alert-triangle', 16)}<div><b>Known to be exploited in the wild</b> — in CISA's KEV catalog since ${isoDate(c.kev.added)}${c.kev.name ? ` as "${E(c.kev.name)}"` : ''}.${c.kev.action ? `<br><span class="fw-sig-muted">Required action: ${E(c.kev.action)}</span>` : ''}</div></div>` : '';
    const refs = (c.refs || []).slice(0, 8).map(r => `<li>${ext(r.url, r.url.replace(/^https?:\/\//, '').slice(0, 70))}${(r.tags || []).length ? ` <small class="fw-sig-muted">${E(r.tags.join(', '))}</small>` : ''}</li>`).join('');
    return `<div class="fw-sig-cve">
      <div class="fw-sig-cve-h">${ring}<div style="flex:1;min-width:0"><div><b class="fw-mono">${E(c.id)}</b>${v ? ` <small class="fw-sig-muted">CVSS ${E(v.version)}</small>` : ''}</div>
        <div class="fw-sig-muted" style="font-size:12px">Published ${isoDate(c.published)}${c.modified ? ' · updated ' + isoDate(c.modified) : ''}${c.status ? ' · ' + E(c.status) : ''}</div>
        <div class="fw-sig-ports" style="margin-top:6px">${words}</div></div></div>
      ${kev}
      <p class="fw-sig-desc">${E(c.description || 'No description.')}</p>
      ${cia}${epss}
      ${(c.products || []).length ? `<div class="fw-sig-h4" style="margin-top:10px">Affected products</div><div class="fw-sig-ports">${c.products.map(p => `<span class="fw-sig-chip">${E(p)}</span>`).join('')}</div>` : ''}
      ${(c.cwe || []).length ? `<div class="fw-sig-h4" style="margin-top:10px">Weakness</div><div>${c.cwe.map(w => ext('https://cwe.mitre.org/data/definitions/' + w.replace('CWE-', '') + '.html', w)).join(' ')}</div>` : ''}
      <div class="fw-sig-links">${ext('https://nvd.nist.gov/vuln/detail/' + c.id, 'NVD')} ${ext('https://www.cve.org/CVERecord?id=' + c.id, 'CVE.org')}${c.kev ? ' ' + ext('https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + c.id, 'CISA KEV') : ''}</div>
      ${refs ? `<details class="fw-sig-raw"><summary>${I('link', 12)} References (${(c.refs || []).length})</summary><ul class="fw-sig-list fw-sig-refs">${refs}</ul></details>` : ''}
    </div>`;
  }
  async function loadCVEs(box, ids) {
    for (const id of ids) {
      const slot = box.querySelector(`[data-cve="${id}"]`);
      if (!slot) return; // popup closed
      if (!cveCache[id]) {
        const r = await F().api('GET', '/api/sdn/ids/cve?id=' + encodeURIComponent(id));
        cveCache[id] = r.ok ? { c: r.data } : { err: (r.data && r.data.error) || 'Not available' };
      }
      slot.innerHTML = cveCardHTML(id, cveCache[id].c, cveCache[id].err);
      const retry = slot.querySelector('[data-retry]');
      if (retry) {
        delete cveCache[id]; // a later opening asks again
        retry.onclick = e => { e.preventDefault(); slot.innerHTML = cveCardHTML(id); loadCVEs(box, [id]); };
      }
    }
  }

  // ── the popup ──────────────────────────────────────────────────────────
  const section = (icon, title, body, extra) => body ? `<section class="fw-sig-sec"${extra || ''}><h3>${I(icon, 15)}${E(title)}</h3>${body}</section>` : '';

  window.fwIDSRulePopup = async function (sid, ctx) {
    ctx = ctx || {};
    const box = document.createElement('div');
    box.className = 'fw-sig';
    box.innerHTML = `<div class="fw-sig-loading">${I('hourglass', 16)} Reading signature ${E(sid)} from the installed rules…</div>`;
    const buttons = [];
    if (ctx.group && ctx.onSuppress && !ctx.suppressed) buttons.push({ label: 'Suppress…', onClick: close => { close(); ctx.onSuppress(ctx.group); } });
    // Block: the outside party only (an internal alert has none)
    if (ctx.group && ctx.onBlock && (ctx.group.dir === 'in' || ctx.group.dir === 'out')) buttons.push({ label: 'Block ' + (ctx.group.incoming ? ctx.group.src : ctx.group.dst) + '…', cls: 'btn-danger', onClick: close => { close(); ctx.onBlock(ctx.group); } });
    buttons.push({ label: 'Close', cls: 'btn-primary' });
    const md = F().modal({ title: `Signature ${sid}`, body: box, width: 900, buttons });
    md.el.querySelector('.modal').classList.add('fw-sig-modal');
    const r = await F().api('GET', '/api/sdn/ids/rule?sid=' + encodeURIComponent(sid));
    if (!r.ok) {
      const g = ctx.group;
      box.innerHTML = `<div class="fw-sig-verdict warn">${I('alert-triangle', 18)}<b>${E((r.data && r.data.error) || 'The rule could not be read')}</b></div>
        ${g ? `<p><b>${E(g.signature)}</b><br><span class="fw-sig-muted">${E(g.category || '')}</span></p>${section('trending-up', 'Seen on your network', seenHTML({}, ctx))}` : ''}`;
      return;
    }
    const rule = r.data, cves = cvesOf(rule);
    const h = md.el.querySelector('.modal-header h3');
    if (h) h.textContent = 'About this signature';
    box.innerHTML = headerHTML(rule, ctx)
      + section('lightbulb', 'In plain words', plainHTML(rule))
      + section('shield-check', 'What to do', adviceHTML(rule, ctx, cves))
      + section('trending-up', 'Seen on your network', ctx.alerts || ctx.group ? seenHTML(rule, ctx) : '')
      + section('bug', cves.length > 1 ? 'Vulnerabilities' : 'Vulnerability', cves.length ? `<p class="fw-sig-muted" style="margin-top:0">From the U.S. National Vulnerability Database and FIRST.org (only the CVE number is sent).</p>${cves.map(id => `<div data-cve="${E(id)}">${cveCardHTML(id)}</div>`).join('')}` : '')
      + section('layers', 'MITRE ATT&CK', mitreHTML(rule))
      + section('info', 'Signature details', factsHTML(rule))
      + section('search', 'How it detects', detectHTML(rule))
      + section('link', 'References', refsHTML(rule));
    const copy = box.querySelector('.fw-sig-copy');
    if (copy) copy.onclick = async () => {
      try { await navigator.clipboard.writeText(rule.raw); F().toast('Rule copied', 'success'); } catch (e) { F().toast('Copy not allowed by the browser', 'error'); }
    };
    loadCVEs(box, cves);
  };
})();
