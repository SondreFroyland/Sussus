; Lab copy of example.com: the name the open-resolver check asks for.
; The address is inside the lab on purpose; nothing ever connects to it.
$TTL 300
@       IN SOA  ns.example.com. hostmaster.example.com. (
                2026120201 3600 600 86400 300 )
@       IN NS   ns.example.com.
ns      IN A    172.28.0.112
@       IN A    172.28.0.112
