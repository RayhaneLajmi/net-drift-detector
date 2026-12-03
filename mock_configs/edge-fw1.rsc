# dec/02/2026 23:05:44 by RouterOS 7.16.1
# software id = 7KQZ-2L4M
#
# model = RB4011iGS+
/interface bridge
add name=bridge-lan
/interface ethernet
set [ find default-name=ether1 ] comment=WAN
/ip pool
add name=dhcp-lan ranges=192.168.88.10-192.168.88.254
/ip address
add address=192.168.88.1/24 interface=bridge-lan network=192.168.88.0
/ip firewall filter
add action=accept chain=input comment="accept established,related" connection-state=established,related
add action=drop chain=input comment="drop invalid" connection-state=invalid
add action=accept chain=input comment="allow ICMP" protocol=icmp
add action=accept chain=input comment="allow mgmt from LAN" in-interface=bridge-lan
add action=accept chain=input comment="temp winbox from anywhere" dst-port=8291 \
    in-interface=ether1 protocol=tcp
add action=drop chain=input comment="drop everything else from WAN"
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1
/ip route
add disabled=no dst-address=0.0.0.0/0 gateway=198.51.100.1
/ip service
set telnet disabled=no
set ftp disabled=yes
set www disabled=yes
set winbox address=192.168.88.0/24
/system identity
set name=edge-fw1
/system ntp client
set enabled=yes
/system ntp client servers
add address=10.20.0.10
