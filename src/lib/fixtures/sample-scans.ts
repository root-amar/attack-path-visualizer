/**
 * Clearly labelled synthetic Nmap XML fixtures for testing and demonstration.
 * In accordance with Phase 1 instructions:
 * "Use a clearly labelled synthetic Nmap XML fixture for automated tests only.
 * Never display test fixture information as real imported user data."
 */

export const SYNTHETIC_LAB_SCAN_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -O -p- -T4 10.10.110.0/24" start="1700000000" startstr="Mon Nov 20 10:00:00 2026" version="7.94" xmloutputversion="1.05">
  <scaninfo type="syn" protocol="tcp" numservices="65535" services="1-65535"/>
  <verbose level="0"/>
  <debugging level="0"/>
  
  <!-- Host 1: Windows Domain Controller -->
  <host starttime="1700000005" endtime="1700000060">
    <status state="up" reason="arp-response" reason_ttl="128"/>
    <address addr="10.10.110.5" addrtype="ipv4"/>
    <address addr="00:50:56:B3:01:A1" addrtype="mac" vendor="VMware"/>
    <hostnames>
      <hostname name="dc01.corp.local" type="PTR"/>
      <hostname name="DC01" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="53">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="domain" product="Microsoft DNS" version="6.1.7601" extrainfo="Windows Server 2019" method="probed" conf="10">
          <cpe>cpe:/a:microsoft:dns:6.1.7601</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="88">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="kerberos-sec" product="Microsoft Windows Kerberos" extrainfo="server time: 2026-11-20 10:00:15Z" method="probed" conf="10">
          <cpe>cpe:/a:microsoft:kerberos</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="135">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="msrpc" product="Microsoft Windows RPC" method="probed" conf="10">
          <cpe>cpe:/o:microsoft:windows</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="389">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="ldap" product="Microsoft Windows Active Directory LDAP" extrainfo="Domain: corp.local" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="microsoft-ds" product="Windows Server 2019 Standard 17763 microsoft-ds" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open" reason="syn-ack" reason_ttl="128"/>
        <service name="ms-wbt-server" product="Microsoft Terminal Services" method="probed" conf="10">
          <cpe>cpe:/a:microsoft:remote_desktop_services</cpe>
        </service>
      </port>
    </ports>
    <os>
      <osmatch name="Microsoft Windows Server 2019" accuracy="98" line="75000">
        <osclass type="general purpose" vendor="Microsoft" osfamily="Windows" osgen="2019" accuracy="98">
          <cpe>cpe:/o:microsoft:windows_server_2019</cpe>
        </osclass>
      </osmatch>
    </os>
    <uptime seconds="864000" lastboot="Mon Nov 10 10:00:00 2026"/>
    <distance value="1"/>
  </host>

  <!-- Host 2: Linux Application Server -->
  <host starttime="1700000006" endtime="1700000045">
    <status state="up" reason="syn-ack" reason_ttl="64"/>
    <address addr="10.10.110.25" addrtype="ipv4"/>
    <address addr="00:50:56:B3:02:B2" addrtype="mac" vendor="VMware"/>
    <hostnames>
      <hostname name="web01.corp.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.4" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
          <cpe>cpe:/o:canonical:ubuntu_linux:22.04</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="http" product="Apache httpd" version="2.4.52" extrainfo="(Ubuntu)" method="probed" conf="10">
          <cpe>cpe:/a:apache:http_server:2.4.52</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="http" product="Apache httpd" version="2.4.52" tunnel="ssl" extrainfo="(Ubuntu)" method="probed" conf="10">
          <cpe>cpe:/a:apache:http_server:2.4.52</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="filtered" reason="no-response"/>
        <service name="mysql" method="table" conf="3"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15 (Ubuntu 22.04)" accuracy="96">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="96">
          <cpe>cpe:/o:linux:linux_kernel:5.15</cpe>
        </osclass>
      </osmatch>
    </os>
    <distance value="1"/>
  </host>

  <!-- Host 3: Perimeter Firewall / Gateway -->
  <host starttime="1700000007" endtime="1700000030">
    <status state="up" reason="syn-ack" reason_ttl="64"/>
    <address addr="10.10.110.1" addrtype="ipv4"/>
    <address addr="00:0C:29:4F:8D:1A" addrtype="mac" vendor="VMware"/>
    <hostnames>
      <hostname name="pf-gw.corp.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="ssh" product="OpenSSH" version="8.8" extrainfo="FreeBSD" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack" reason_ttl="64"/>
        <service name="http" product="nginx" tunnel="ssl" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset" reason_ttl="64"/>
      </port>
    </ports>
    <os>
      <osmatch name="FreeBSD 13.0-RELEASE (pfSense)" accuracy="94">
        <osclass type="firewall" vendor="FreeBSD" osfamily="FreeBSD" osgen="13.X" accuracy="94">
          <cpe>cpe:/o:freebsd:freebsd:13.0</cpe>
        </osclass>
      </osmatch>
    </os>
  </host>

  <runstats>
    <finished time="1700000060" timestr="Mon Nov 20 10:01:00 2026" summary="Nmap done at Mon Nov 20 10:01:00 2026; 3 IP addresses (3 hosts up) scanned in 60.00 seconds" elapsed="60.00" exit="success"/>
    <hosts up="3" down="0" total="3"/>
  </runstats>
</nmaprun>`;

export const EMPTY_HOSTS_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sn 192.168.99.0/24" start="1700000000" version="7.94">
  <runstats>
    <finished time="1700000010" elapsed="10.00" summary="Nmap done: 256 IP addresses (0 hosts up)"/>
    <hosts up="0" down="256" total="256"/>
  </runstats>
</nmaprun>`;

export const INVALID_XML_CONTENT = `This is not valid XML at all. <unclosed tag`;
