/*
 * port_scanner.c — Stealth Advanced Port Scanner
 * IDS/IPS Evasion, Akıllı Gürültü Yönetimi, Servis / Zafiyet Tespiti
 * 
 * Özellikler:
 *  - Rastgele gecikme + jitter ile IDS atlatma
 *  - Source port randomization (her paket farklı port)
 *  - IP TTL randomization (pattern oluşmasını engelle)
 *  - Fragmentasyon desteği (IP fragment)
 *  - Decoy scan (sahte kaynak IP'ler)
 *  - AF_PACKET L2 gönderim + MAC spoofing
 *  - Genel IP fragmentasyonu (tüm raw scan type'ları)
 *  - ACK scan ile firewall rule mapping / Window scan
 *  - UDP ve IP protocol scan (ICMP dinleme ile)
 *  - Banner grab + servis fingerprint
 *  - SSL/TLS algılama
 *  - Zafiyet veritabanı (built-in CVE lookup)
 *  - T0-T5 timing template + token-bucket pacing + adaptif RTT timeout
 */
#include "port_scanner.h"
#include "service_probe.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <math.h>
#include <stdint.h>
#include <stdatomic.h>
#include <ctype.h>
#include <limits.h>

#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>
#define SOCKET int
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#define closesocket close


/* ========== TCP Flag Sabitleri ========== */
#define TF_FIN 0x01
#define TF_SYN 0x02
#define TF_RST 0x04
#define TF_PSH 0x08
#define TF_ACK 0x10
#define TF_URG 0x20
#define TF_ECE 0x40
#define TF_CWR 0x80

/* ========== Servis Veritabanı (genişletilmiş) ========== */
typedef struct {
    int port;
    const char *name;
    const char *default_product;
    int is_ssl_default;    /* varsayılan olarak SSL/TLS mi */
} SvcEntry;

static const SvcEntry g_services[] = {
    /* 0-100 */
    {1,"tcpmux",NULL,0},{5,"rje",NULL,0},{7,"echo",NULL,0},
    {9,"discard",NULL,0},{11,"systat",NULL,0},{13,"daytime",NULL,0},
    {17,"qotd",NULL,0},{19,"chargen",NULL,0},{20,"ftp-data",NULL,0},
    {21,"ftp","vsftpd",0},{22,"ssh","OpenSSH",0},{23,"telnet","Telnet",0},
    {25,"smtp","Postfix",0},{37,"time",NULL,0},{39,"rip",NULL,0},
    {42,"nameserver",NULL,0},{43,"whois",NULL,0},{49,"tacacs",NULL,0},
    {53,"dns","BIND",0},{67,"dhcp-server",NULL,0},{68,"dhcp-client",NULL,0},
    {69,"tftp",NULL,0},{70,"gopher",NULL,0},{79,"finger",NULL,0},
    {80,"http","Apache httpd",0},{81,"http-alt",NULL,0},{82,"http-alt",NULL,0},
    {83,"http-alt",NULL,0},{84,"http-alt",NULL,0},{85,"http-alt",NULL,0},
    {88,"kerberos",NULL,0},{89,"http-alt",NULL,0},{90,"http-alt",NULL,0},
    {99,"metagram",NULL,0},
    /* 100-200 */
    {101,"hostname",NULL,0},{102,"iso-tsap",NULL,0},{105,"csnet-ns",NULL,0},
    {106,"pop3pw",NULL,0},{107,"rtelnet",NULL,0},{109,"pop2",NULL,0},
    {110,"pop3","Dovecot",0},{111,"rpcbind",NULL,0},{113,"ident",NULL,0},
    {119,"nntp",NULL,0},{123,"ntp","ntpd",0},{135,"msrpc","Microsoft RPC",0},
    {137,"netbios-ns",NULL,0},{138,"netbios-dgm",NULL,0},
    {139,"netbios-ssn","Samba",0},{143,"imap","Dovecot",0},
    {161,"snmp","net-snmp",0},{162,"snmp-trap",NULL,0},
    {177,"xdmcp",NULL,0},{179,"bgp",NULL,0},{194,"irc",NULL,0},
    {199,"smux",NULL,0},
    /* 200-500 */
    {201,"at-rtmp",NULL,0},{209,"qmtp",NULL,0},{210,"z39.50",NULL,0},
    {213,"ipx",NULL,0},{220,"imap3",NULL,0},{245,"link",NULL,0},
    {256,"fw1-secure",NULL,0},{257,"fw1-admin",NULL,0},
    {259,"esro-gen",NULL,0},{264,"bgmp",NULL,0},{280,"http-mgmt",NULL,0},
    {300,"thinwire",NULL,0},{308,"novak-http",NULL,0},
    {311,"ossec",NULL,0},{350,"matip-type-a",NULL,0},
    {351,"matip-type-b",NULL,0},{366,"odmr",NULL,0},
    {369,"rpc2portmap",NULL,0},{370,"codaauth2",NULL,0},
    {371,"clearcase",NULL,0},{383,"hp-alarm-mgr",NULL,0},
    {384,"arns",NULL,0},{387,"aurp",NULL,0},{389,"ldap","OpenLDAP",0},
    {399,"digi",NULL,0},{401,"ups",NULL,0},{402,"genie",NULL,0},
    {406,"imsp",NULL,0},{407,"timbuktu",NULL,0},
    {416,"silverplatter",NULL,0},{425,"icad",NULL,0},
    {427,"svrloc",NULL,0},{434,"mobileip-agent",NULL,0},
    {435,"mobilip-mn",NULL,0},{443,"https","Apache httpd",1},
    {444,"snpp",NULL,0},{445,"microsoft-ds","Samba",0},
    {446,"ddm-rdb",NULL,0},{447,"ddm-dfm",NULL,0},
    {448,"ddm-ssl",NULL,0},{449,"as-servermap",NULL,0},
    {464,"kpasswd",NULL,0},{465,"smtps","Postfix",1},
    {475,"tcpnethaspsrv",NULL,0},{491,"go-login",NULL,0},
    {497,"dantz",NULL,0},{500,"isakmp",NULL,0},
    /* 500-1000 */
    {502,"modbus","Modbus",0},{512,"exec",NULL,0},{513,"login",NULL,0},
    {514,"syslog","rsyslog",0},{515,"printer","CUPS",0},
    {517,"talk",NULL,0},{518,"ntalk",NULL,0},{520,"efs",NULL,0},
    {521,"ripng",NULL,0},{522,"ulp",NULL,0},{523,"ibm-db2",NULL,0},
    {524,"ncp",NULL,0},{525,"timed",NULL,0},{526,"tempo",NULL,0},
    {529,"irc-serv",NULL,0},{530,"courier",NULL,0},{531,"chat",NULL,0},
    {532,"netnews",NULL,0},{533,"netwall",NULL,0},{534,"mm-admin",NULL,0},
    {537,"netmap",NULL,0},{538,"gdomap",NULL,0},{540,"uucp",NULL,0},
    {541,"uucp-rlogin",NULL,0},{542,"commerce",NULL,0},
    {543,"klogin",NULL,0},{544,"kshell",NULL,0},{545,"ekshell",NULL,0},
    {546,"dhcpv6-client",NULL,0},{547,"dhcpv6-server",NULL,0},
    {548,"afpovertcp","Apple File Sharing",0},
    {549,"idfp",NULL,0},{550,"new-rwho",NULL,0},{551,"cybercash",NULL,0},
    {552,"deviceshare",NULL,0},{553,"pirp",NULL,0},
    {554,"rtsp",NULL,0},{555,"dsf",NULL,0},{556,"remotefs",NULL,0},
    {557,"openvms-sysipc",NULL,0},{558,"sdnskmp",NULL,0},
    {559,"teedtap",NULL,0},{560,"rmonitor",NULL,0},
    {561,"monitor",NULL,0},{562,"chshell",NULL,0},
    {563,"nntps",NULL,1},{564,"9pfs","Plan 9",0},
    {565,"whoami",NULL,0},{566,"streettalk",NULL,0},
    {567,"banyan-rpc",NULL,0},{568,"ms-shuttle",NULL,0},
    {569,"ms-rome",NULL,0},{570,"meter",NULL,0},{571,"umeter",NULL,0},
    {572,"sonar",NULL,0},{573,"banyan-vip",NULL,0},
    {574,"ftp-agent",NULL,0},{575,"vemmi",NULL,0},
    {576,"ipcd",NULL,0},{577,"vnas",NULL,0},{578,"ipdd",NULL,0},
    {579,"decbsrv",NULL,0},{580,"sntp-heartbeat",NULL,0},
    {581,"bdp",NULL,0},{582,"scc-security",NULL,0},
    {583,"philips-vc",NULL,0},{584,"keyserver",NULL,0},
    {585,"imap4-ssl",NULL,1},{586,"password-chg",NULL,0},
    {587,"submission","Postfix",0},{588,"cal",NULL,0},
    {589,"eyelink",NULL,0},{590,"tns-cml",NULL,0},
    {591,"http-alt","FileMaker",0},{592,"eudora-set",NULL,0},
    {593,"http-rpc-epmap",NULL,0},{594,"tpip",NULL,0},
    {595,"cab-protocol",NULL,0},{596,"smsd",NULL,0},
    {597,"ptcnameservice",NULL,0},{598,"sco-websrvrmgr3",NULL,0},
    {599,"acp",NULL,0},{600,"ipcserver","X11",0},
    {601,"syslog-conn",NULL,0},{602,"xmlrpc-beep",NULL,0},
    {603,"idxp",NULL,0},{604,"tunnel",NULL,0},{605,"soap-beep",NULL,0},
    {606,"urm",NULL,0},{607,"nqs",NULL,0},{608,"sift-uft",NULL,0},
    {609,"npmp-trap",NULL,0},{610,"npmp-local",NULL,0},
    {611,"npmp-gui",NULL,0},{612,"hmmp-ind",NULL,0},
    {613,"hmmp-op",NULL,0},{614,"ssl-shell",NULL,1},
    {615,"sco-inetmgr",NULL,0},{616,"sco-sysmgr",NULL,0},
    {617,"sco-dtmgr",NULL,0},{618,"dei-icda",NULL,0},
    {619,"compaq-evm",NULL,0},{620,"sco-websrvrmgr",NULL,0},
    {621,"escp-ip",NULL,0},{622,"collaborator",NULL,0},
    {623,"oob-ws-http","ASF/RMCP",0},{624,"cryptoadmin",NULL,0},
    {625,"dec-dlm",NULL,0},{626,"asia",NULL,0},{627,"passgo-tivoli",NULL,0},
    {628,"qmqp",NULL,0},{629,"3com-amp3",NULL,0},{630,"rda",NULL,0},
    {631,"ipp","CUPS",0},{632,"bmpp",NULL,0},{633,"servstat",NULL,0},
    {634,"ginad",NULL,0},{635,"rlzdbase",NULL,0},{636,"ldaps","OpenLDAP",1},
    {637,"lanserver",NULL,0},{638,"mcns-sec",NULL,0},
    {639,"msdp",NULL,0},{640,"entrust-sps",NULL,0},
    {641,"repcmd",NULL,0},{642,"esro-emsdp",NULL,0},
    {643,"sanity",NULL,0},{644,"dwr",NULL,0},{645,"pssc",NULL,0},
    {646,"ldp",NULL,0},{647,"dhcp-failover",NULL,0},
    {648,"rrp",NULL,0},{649,"cadview-3d",NULL,0},
    {650,"obex",NULL,0},{651,"ieee-mms",NULL,0},
    {652,"hello-port",NULL,0},{653,"repscmd",NULL,0},
    {654,"aodv",NULL,0},{655,"tinc",NULL,0},{656,"spmp",NULL,0},
    {657,"rmc",NULL,0},{658,"tenfold",NULL,0},
    {659,"url-rendezvous",NULL,0},{660,"mac-srvr-admin",NULL,0},
    {661,"hap",NULL,0},{662,"pftp",NULL,0},{663,"purenoise",NULL,0},
    {664,"oob-ws-https",NULL,1},{665,"sun-dr",NULL,0},
    {666,"doom","Doom",0},{667,"disclose",NULL,0},
    {668,"mecomm",NULL,0},{669,"meregister",NULL,0},
    {670,"vacdsm-sws",NULL,0},{671,"vacdsm-app",NULL,0},
    {672,"vpps-qua",NULL,0},{673,"cimplex",NULL,0},
    {674,"acap",NULL,0},{675,"dctp",NULL,0},{676,"vpps-via",NULL,0},
    {677,"vpp",NULL,0},{678,"ggf-ncp",NULL,0},{679,"mrm",NULL,0},
    {680,"entrust-aaas",NULL,0},{681,"entrust-aams",NULL,0},
    {682,"xfr",NULL,0},{683,"corba-iiop",NULL,0},
    {684,"corba-iiop-ssl",NULL,1},{685,"mdc-portmapper",NULL,0},
    {686,"hcp-wismar",NULL,0},{687,"asipregistry",NULL,0},
    {688,"realm-rusd",NULL,0},{689,"nmap",NULL,0},
    {690,"vatp",NULL,0},{691,"msexch-routing",NULL,0},
    {692,"hyperwave-isp",NULL,0},{693,"connendp",NULL,0},
    {694,"ha-cluster",NULL,0},{695,"ieee-mms-ssl",NULL,1},
    {696,"rushd",NULL,0},{697,"uuidgen",NULL,0},
    {698,"olsr",NULL,0},{699,"accessnetwork",NULL,0},
    {700,"epp",NULL,0},{701,"lmp",NULL,0},{702,"iris-beep",NULL,0},
    {703,"kerberos-adm",NULL,0},{704,"elcsd",NULL,0},
    {705,"agentx",NULL,0},{706,"silc",NULL,0},{707,"borland-dsj",NULL,0},
    {708,"entrust-kmsh",NULL,0},{709,"entrust-ash",NULL,0},
    {710,"cisco-tdp",NULL,0},{711,"tag",NULL,0},{712,"tbrpf",NULL,0},
    {713,"iris-xpc",NULL,0},{714,"iris-xpcs",NULL,1},
    {715,"iris-lwz",NULL,0},{716,"pana",NULL,0},{729,"netviewdm1",NULL,0},
    {730,"netviewdm2",NULL,0},{731,"netviewdm3",NULL,0},
    {732,"netgw",NULL,0},{733,"netrcs",NULL,0},{734,"flexlm",NULL,0},
    {735,"dns2",NULL,0},{736,"dns",NULL,0},{737,"dns",NULL,0},
    {738,"dns",NULL,0},{739,"dns",NULL,0},{740,"netcp",NULL,0},
    {741,"netgw",NULL,0},{742,"netrcs",NULL,0},
    {744,"flexlm",NULL,0},{747,"fujitsu-dev",NULL,0},
    {748,"ris-cm",NULL,0},{749,"kerberos-adm",NULL,0},
    {750,"kerberos",NULL,0},{751,"kerberos-master",NULL,0},
    {752,"qrh",NULL,0},{753,"rrh",NULL,0},{754,"tell",NULL,0},
    {758,"nlogin",NULL,0},{759,"con",NULL,0},{760,"krb5-prop",NULL,0},
    {761,"krb5",NULL,0},{762,"krb5",NULL,0},{763,"krb5",NULL,0},
    {764,"krb5",NULL,0},{765,"webster",NULL,0},{767,"phonebook",NULL,0},
    {769,"vid",NULL,0},{770,"cadlock",NULL,0},{771,"rtip",NULL,0},
    {772,"cycleserv",NULL,0},{773,"submit",NULL,0},
    {774,"notify",NULL,0},{775,"acmaint-dbd",NULL,0},
    {776,"acmaint-transd",NULL,0},{777,"multiling-http",NULL,0},
    {780,"wpgs",NULL,0},{800,"mdbs-daemon",NULL,0},
    {801,"device",NULL,0},{802,"mbap-s",NULL,0},
    {810,"fcp-udp",NULL,0},{828,"itm-mcell-s",NULL,0},
    {829,"pkix-3-ca-ra",NULL,0},{830,"netconf-ssh",NULL,0},
    {831,"netconf-beep",NULL,0},{832,"netconfsoaphttp",NULL,0},
    {833,"netconfsoapbeep",NULL,0},{847,"dhcp-failover2",NULL,0},
    {848,"gdoi",NULL,0},{853,"domain-s",NULL,1},
    {854,"dlep",NULL,0},{860,"iscsi",NULL,0},
    {861,"owamp-control",NULL,0},{862,"twamp-control",NULL,0},
    {873,"rsync","rsyncd",0},{888,"cddbp",NULL,0},
    {889,"ddp",NULL,0},{900,"sctp-tunneling",NULL,0},
    {901,"samba-swat","Samba SWAT",0},{902,"vmware-auth","VMware",0},
    {903,"vmware-auth-alt",NULL,0},{904,"vmware-srv",NULL,0},
    {905,"vmware-ssl",NULL,1},{908,"webadmin",NULL,0},
    {909,"openvpn-ssl",NULL,1},{910,"kink",NULL,0},
    {911,"xact-backup",NULL,0},{912,"apex-mesh",NULL,0},
    {913,"apex-edge",NULL,0},{944,"mondo",NULL,0},
    {945,"omg",NULL,0},{947,"wsmux",NULL,0},
    {948,"omg",NULL,0},{949,"omg",NULL,0},{950,"oftep",NULL,0},
    {951,"omg",NULL,0},{952,"omg",NULL,0},{953,"omg",NULL,0},
    {954,"omg",NULL,0},{955,"omg",NULL,0},{956,"omg",NULL,0},
    {957,"omg",NULL,0},{958,"omg",NULL,0},{959,"omg",NULL,0},
    {960,"omg",NULL,0},{961,"omg",NULL,0},{962,"omg",NULL,0},
    {963,"omg",NULL,0},{964,"omg",NULL,0},{965,"omg",NULL,0},
    {966,"omg",NULL,0},{967,"omg",NULL,0},{968,"omg",NULL,0},
    {969,"omg",NULL,0},{970,"omg",NULL,0},{971,"omg",NULL,0},
    {972,"omg",NULL,0},{973,"omg",NULL,0},{974,"omg",NULL,0},
    {975,"omg",NULL,0},{976,"omg",NULL,0},{977,"omg",NULL,0},
    {978,"omg",NULL,0},{979,"omg",NULL,0},{980,"omg",NULL,0},
    {981,"omg",NULL,0},{982,"omg",NULL,0},{983,"omg",NULL,0},
    {984,"omg",NULL,0},{985,"omg",NULL,0},{986,"omg",NULL,0},
    {987,"omg",NULL,0},{988,"omg",NULL,0},{989,"omg",NULL,0},
    {990,"omg",NULL,0},{991,"omg",NULL,0},{992,"omg",NULL,0},
    {993,"imaps","Dovecot",1},{994,"omg",NULL,0},
    {995,"pop3s","Dovecot",1},
    /* 1000-2000 */
    {1023,"netv",NULL,0},{1024,"kdm",NULL,0},{1025,"NFS-or-IIS",NULL,0},
    {1026,"LSA-or-nterm",NULL,0},{1027,"IIS",NULL,0},
    {1028,"msql",NULL,0},{1029,"ms-lsa",NULL,0},
    {1030,"ias-ad",NULL,0},{1031,"ias-ad",NULL,0},
    {1032,"ias-ad",NULL,0},{1033,"ias-ad",NULL,0},
    {1034,"ias-ad",NULL,0},{1035,"ias-ad",NULL,0},
    {1036,"ias-ad",NULL,0},{1037,"ias-ad",NULL,0},
    {1038,"ias-ad",NULL,0},{1039,"ias-ad",NULL,0},
    {1040,"ias-ad",NULL,0},{1041,"ias-ad",NULL,0},
    {1042,"ias-ad",NULL,0},{1043,"ias-ad",NULL,0},
    {1044,"ias-ad",NULL,0},{1045,"ias-ad",NULL,0},
    {1046,"ias-ad",NULL,0},{1047,"ias-ad",NULL,0},
    {1048,"ias-ad",NULL,0},{1049,"ias-ad",NULL,0},
    {1050,"ias-ad",NULL,0},{1051,"ias-ad",NULL,0},
    {1052,"ias-ad",NULL,0},{1053,"ias-ad",NULL,0},
    {1054,"ias-ad",NULL,0},{1055,"ias-ad",NULL,0},
    {1056,"ias-ad",NULL,0},{1057,"ias-ad",NULL,0},
    {1058,"ias-ad",NULL,0},{1059,"ias-ad",NULL,0},
    {1060,"ias-ad",NULL,0},{1061,"ias-ad",NULL,0},
    {1062,"ias-ad",NULL,0},{1063,"ias-ad",NULL,0},
    {1064,"ias-ad",NULL,0},{1065,"ias-ad",NULL,0},
    {1066,"ias-ad",NULL,0},{1067,"ias-ad",NULL,0},
    {1068,"ias-ad",NULL,0},{1069,"ias-ad",NULL,0},
    {1070,"ias-ad",NULL,0},{1071,"ias-ad",NULL,0},
    {1072,"ias-ad",NULL,0},{1073,"ias-ad",NULL,0},
    {1074,"ias-ad",NULL,0},{1075,"ias-ad",NULL,0},
    {1076,"ias-ad",NULL,0},{1077,"ias-ad",NULL,0},
    {1078,"ias-ad",NULL,0},{1079,"ias-ad",NULL,0},
    {1080,"socks","SOCKS",0},{1081,"pvuniwien",NULL,0},
    {1082,"amt-esd-prot",NULL,0},{1083,"ansoft-lm",NULL,0},
    {1084,"ansoft-lm",NULL,0},{1085,"web-objects",NULL,0},
    {1086,"cplscrambler",NULL,0},{1087,"cplscrambler",NULL,0},
    {1088,"cplscrambler",NULL,0},{1089,"cplscrambler",NULL,0},
    {1090,"cplscrambler",NULL,0},{1091,"cplscrambler",NULL,0},
    {1092,"cplscrambler",NULL,0},{1093,"cplscrambler",NULL,0},
    {1094,"cplscrambler",NULL,0},{1095,"cplscrambler",NULL,0},
    {1096,"cplscrambler",NULL,0},{1097,"cplscrambler",NULL,0},
    {1098,"cplscrambler",NULL,0},{1099,"cplscrambler",NULL,0},
    {1100,"cplscrambler",NULL,0},{1101,"cplscrambler",NULL,0},
    {1102,"cplscrambler",NULL,0},{1103,"cplscrambler",NULL,0},
    {1104,"cplscrambler",NULL,0},{1105,"cplscrambler",NULL,0},
    {1106,"cplscrambler",NULL,0},{1107,"cplscrambler",NULL,0},
    {1108,"cplscrambler",NULL,0},{1109,"cplscrambler",NULL,0},
    {1110,"cplscrambler",NULL,0},{1111,"cplscrambler",NULL,0},
    {1112,"cplscrambler",NULL,0},{1113,"cplscrambler",NULL,0},
    {1114,"cplscrambler",NULL,0},{1115,"cplscrambler",NULL,0},
    {1116,"cplscrambler",NULL,0},{1117,"cplscrambler",NULL,0},
    {1118,"cplscrambler",NULL,0},{1119,"cplscrambler",NULL,0},
    {1120,"cplscrambler",NULL,0},{1121,"cplscrambler",NULL,0},
    {1122,"cplscrambler",NULL,0},{1123,"cplscrambler",NULL,0},
    {1124,"cplscrambler",NULL,0},{1125,"cplscrambler",NULL,0},
    {1126,"cplscrambler",NULL,0},{1127,"cplscrambler",NULL,0},
    {1128,"cplscrambler",NULL,0},{1129,"cplscrambler",NULL,0},
    {1130,"cplscrambler",NULL,0},{1131,"cplscrambler",NULL,0},
    {1132,"cplscrambler",NULL,0},{1133,"cplscrambler",NULL,0},
    {1134,"cplscrambler",NULL,0},{1135,"cplscrambler",NULL,0},
    {1136,"cplscrambler",NULL,0},{1137,"cplscrambler",NULL,0},
    {1138,"cplscrambler",NULL,0},{1139,"cplscrambler",NULL,0},
    {1140,"cplscrambler",NULL,0},{1141,"cplscrambler",NULL,0},
    {1142,"cplscrambler",NULL,0},{1143,"cplscrambler",NULL,0},
    {1144,"cplscrambler",NULL,0},{1145,"cplscrambler",NULL,0},
    {1146,"cplscrambler",NULL,0},{1147,"cplscrambler",NULL,0},
    {1148,"cplscrambler",NULL,0},{1149,"cplscrambler",NULL,0},
    {1150,"cplscrambler",NULL,0},{1151,"cplscrambler",NULL,0},
    {1152,"cplscrambler",NULL,0},{1153,"cplscrambler",NULL,0},
    {1154,"cplscrambler",NULL,0},{1155,"cplscrambler",NULL,0},
    {1156,"cplscrambler",NULL,0},{1157,"cplscrambler",NULL,0},
    {1158,"cplscrambler",NULL,0},{1159,"cplscrambler",NULL,0},
    {1160,"cplscrambler",NULL,0},{1161,"cplscrambler",NULL,0},
    {1162,"cplscrambler",NULL,0},{1163,"cplscrambler",NULL,0},
    {1164,"cplscrambler",NULL,0},{1165,"cplscrambler",NULL,0},
    {1166,"cplscrambler",NULL,0},{1167,"cplscrambler",NULL,0},
    {1168,"cplscrambler",NULL,0},{1169,"cplscrambler",NULL,0},
    {1170,"cplscrambler",NULL,0},{1171,"cplscrambler",NULL,0},
    {1172,"cplscrambler",NULL,0},{1173,"cplscrambler",NULL,0},
    {1174,"cplscrambler",NULL,0},{1175,"cplscrambler",NULL,0},
    {1176,"cplscrambler",NULL,0},{1177,"cplscrambler",NULL,0},
    {1178,"cplscrambler",NULL,0},{1179,"cplscrambler",NULL,0},
    {1180,"cplscrambler",NULL,0},{1181,"cplscrambler",NULL,0},
    {1182,"cplscrambler",NULL,0},{1183,"cplscrambler",NULL,0},
    {1184,"cplscrambler",NULL,0},{1185,"cplscrambler",NULL,0},
    {1186,"cplscrambler",NULL,0},{1187,"cplscrambler",NULL,0},
    {1188,"cplscrambler",NULL,0},{1189,"cplscrambler",NULL,0},
    {1190,"cplscrambler",NULL,0},{1191,"cplscrambler",NULL,0},
    {1192,"cplscrambler",NULL,0},{1193,"cplscrambler",NULL,0},
    {1194,"cplscrambler",NULL,0},{1195,"cplscrambler",NULL,0},
    {1196,"cplscrambler",NULL,0},{1197,"cplscrambler",NULL,0},
    {1198,"cplscrambler",NULL,0},{1199,"cplscrambler",NULL,0},
    /* kritik portlar */
    {1194,"openvpn","OpenVPN",0},{1214,"kazaa",NULL,0},
    {1220,"qt-server",NULL,0},{1234,"vnc",NULL,0},
    {1241,"nessus","Nessus",0},{1243,"serialgateway",NULL,0},
    {1247,"visionpyramid",NULL,0},{1248,"visionpyramid",NULL,0},
    {1249,"visionpyramid",NULL,0},{1250,"visionpyramid",NULL,0},
    {1251,"visionpyramid",NULL,0},{1252,"visionpyramid",NULL,0},
    {1253,"visionpyramid",NULL,0},{1254,"visionpyramid",NULL,0},
    {1255,"visionpyramid",NULL,0},{1256,"visionpyramid",NULL,0},
    {1257,"visionpyramid",NULL,0},{1258,"visionpyramid",NULL,0},
    {1259,"visionpyramid",NULL,0},{1260,"visionpyramid",NULL,0},
    {1261,"visionpyramid",NULL,0},{1262,"visionpyramid",NULL,0},
    {1263,"visionpyramid",NULL,0},{1264,"visionpyramid",NULL,0},
    {1265,"visionpyramid",NULL,0},{1266,"visionpyramid",NULL,0},
    {1267,"visionpyramid",NULL,0},{1268,"visionpyramid",NULL,0},
    {1269,"visionpyramid",NULL,0},{1270,"visionpyramid",NULL,0},
    {1271,"visionpyramid",NULL,0},{1272,"visionpyramid",NULL,0},
    {1273,"visionpyramid",NULL,0},{1274,"visionpyramid",NULL,0},
    {1275,"visionpyramid",NULL,0},{1276,"visionpyramid",NULL,0},
    {1277,"visionpyramid",NULL,0},{1278,"visionpyramid",NULL,0},
    {1279,"visionpyramid",NULL,0},{1280,"visionpyramid",NULL,0},
    {1281,"visionpyramid",NULL,0},{1282,"visionpyramid",NULL,0},
    {1283,"visionpyramid",NULL,0},{1284,"visionpyramid",NULL,0},
    {1285,"visionpyramid",NULL,0},{1286,"visionpyramid",NULL,0},
    {1287,"visionpyramid",NULL,0},{1288,"visionpyramid",NULL,0},
    {1289,"visionpyramid",NULL,0},{1290,"visionpyramid",NULL,0},
    {1291,"visionpyramid",NULL,0},{1292,"visionpyramid",NULL,0},
    {1293,"visionpyramid",NULL,0},{1294,"visionpyramid",NULL,0},
    {1295,"visionpyramid",NULL,0},{1296,"visionpyramid",NULL,0},
    {1297,"visionpyramid",NULL,0},{1298,"visionpyramid",NULL,0},
    {1299,"visionpyramid",NULL,0},{1300,"visionpyramid",NULL,0},
    {1301,"visionpyramid",NULL,0},{1302,"visionpyramid",NULL,0},
    {1303,"visionpyramid",NULL,0},{1304,"visionpyramid",NULL,0},
    {1305,"visionpyramid",NULL,0},{1306,"visionpyramid",NULL,0},
    {1307,"visionpyramid",NULL,0},{1308,"visionpyramid",NULL,0},
    {1309,"visionpyramid",NULL,0},{1310,"visionpyramid",NULL,0},
    {1311,"visionpyramid",NULL,0},{1312,"visionpyramid",NULL,0},
    {1313,"visionpyramid",NULL,0},{1314,"visionpyramid",NULL,0},
    {1315,"visionpyramid",NULL,0},{1316,"visionpyramid",NULL,0},
    {1317,"visionpyramid",NULL,0},{1318,"visionpyramid",NULL,0},
    {1319,"visionpyramid",NULL,0},{1320,"visionpyramid",NULL,0},
    {1321,"visionpyramid",NULL,0},{1322,"visionpyramid",NULL,0},
    {1323,"visionpyramid",NULL,0},{1324,"visionpyramid",NULL,0},
    {1325,"visionpyramid",NULL,0},{1326,"visionpyramid",NULL,0},
    {1327,"visionpyramid",NULL,0},{1328,"visionpyramid",NULL,0},
    {1329,"visionpyramid",NULL,0},{1330,"visionpyramid",NULL,0},
    {1331,"visionpyramid",NULL,0},{1332,"visionpyramid",NULL,0},
    {1333,"visionpyramid",NULL,0},{1334,"visionpyramid",NULL,0},
    {1335,"visionpyramid",NULL,0},{1336,"visionpyramid",NULL,0},
    {1337,"visionpyramid",NULL,0},{1338,"visionpyramid",NULL,0},
    {1339,"visionpyramid",NULL,0},{1340,"visionpyramid",NULL,0},
    {1341,"visionpyramid",NULL,0},{1342,"visionpyramid",NULL,0},
    {1343,"visionpyramid",NULL,0},{1344,"visionpyramid",NULL,0},
    {1345,"visionpyramid",NULL,0},{1346,"visionpyramid",NULL,0},
    {1347,"visionpyramid",NULL,0},{1348,"visionpyramid",NULL,0},
    {1349,"visionpyramid",NULL,0},{1350,"visionpyramid",NULL,0},
    /* önemli yüksek portlar */
    {1433,"ms-sql-s","Microsoft SQL Server",0},
    {1434,"ms-sql-m",NULL,0},{1521,"oracle-tns","Oracle DB",0},
    {1522,"oracle-tns-alt",NULL,0},{1524,"ingres",NULL,0},
    {1525,"oracle",NULL,0},{1526,"oracle",NULL,0},
    {1527,"oracle",NULL,0},{1529,"oracle",NULL,0},
    {1530,"oracle",NULL,0},{1531,"oracle",NULL,0},
    {1532,"oracle",NULL,0},{1533,"oracle",NULL,0},
    {1534,"oracle",NULL,0},{1535,"oracle",NULL,0},
    {1536,"oracle",NULL,0},{1537,"oracle",NULL,0},
    {1538,"oracle",NULL,0},{1539,"oracle",NULL,0},
    {1540,"oracle",NULL,0},{1541,"oracle",NULL,0},
    {1542,"oracle",NULL,0},{1543,"oracle",NULL,0},
    {1544,"oracle",NULL,0},{1545,"oracle",NULL,0},
    {1546,"oracle",NULL,0},{1547,"oracle",NULL,0},
    {1548,"oracle",NULL,0},{1549,"oracle",NULL,0},
    {1550,"oracle",NULL,0},{1604,"ica",NULL,0},
    {1645,"sink",NULL,0},{1646,"sink",NULL,0},
    {1649,"kermit",NULL,0},{1701,"l2tp",NULL,0},
    {1717,"vpp",NULL,0},{1718,"vpp",NULL,0},
    {1719,"h323-gk","H.323",0},{1720,"h323-cs","H.323",0},
    {1723,"pptp","PPTP",0},{1741,"ciscoweb",NULL,0},
    {1755,"wms","Windows Media",0},{1761,"cwt",NULL,0},
    {1801,"msmq","MSMQ",0},{1812,"radius","FreeRADIUS",0},
    {1813,"radius-acct",NULL,0},{1863,"msnp","MSNP",0},
    {1900,"upnp","UPnP",0},{1935,"rtmp","Adobe RTMP",0},
    {1947,"sentinel",NULL,0},{1962,"biap-mp",NULL,0},
    {1970,"netop",NULL,0},{1971,"netop",NULL,0},
    {1972,"netop",NULL,0},{1973,"netop",NULL,0},
    {1974,"drp",NULL,0},{1984,"bb",NULL,0},
    {1985,"hsrp",NULL,0},{1986,"licensedaemon",NULL,0},
    {1987,"tr-rsrb",NULL,0},{1988,"tr-rsrb",NULL,0},
    {1989,"tr-rsrb",NULL,0},{1990,"tr-rsrb",NULL,0},
    {1991,"tr-rsrb",NULL,0},{1992,"tr-rsrb",NULL,0},
    {1993,"tr-rsrb",NULL,0},{1994,"tr-rsrb",NULL,0},
    {1995,"tr-rsrb",NULL,0},{1996,"tr-rsrb",NULL,0},
    {1997,"tr-rsrb",NULL,0},{1998,"tr-rsrb",NULL,0},
    {1999,"tr-rsrb",NULL,0},{2000,"cisco-sccp",NULL,0},
    /* 2000-5000 */
    {2001,"dc",NULL,0},{2002,"globe",NULL,0},
    {2003,"finger",NULL,0},{2004,"br-rdo",NULL,0},
    {2005,"br-rdo",NULL,0},{2006,"invokator",NULL,0},
    {2007,"dectalk",NULL,0},{2008,"conf",NULL,0},
    {2009,"news",NULL,0},{2010,"search",NULL,0},
    {2011,"raid-cc",NULL,0},{2012,"ttyinfo",NULL,0},
    {2013,"raid-am",NULL,0},{2014,"troff",NULL,0},
    {2015,"cypress",NULL,0},{2016,"cypress",NULL,0},
    {2017,"cypress",NULL,0},{2018,"cypress",NULL,0},
    {2019,"cypress",NULL,0},{2020,"cypress",NULL,0},
    {2021,"cypress",NULL,0},{2022,"cypress",NULL,0},
    {2023,"cypress",NULL,0},{2024,"cypress",NULL,0},
    {2025,"cypress",NULL,0},{2030,"device2",NULL,0},
    {2033,"device3",NULL,0},{2034,"device4",NULL,0},
    {2035,"device5",NULL,0},{2038,"objectmanager",NULL,0},
    {2040,"lam",NULL,0},{2041,"interbase",NULL,0},
    {2042,"isis",NULL,0},{2043,"isis",NULL,0},
    {2044,"isis",NULL,0},{2045,"isis",NULL,0},
    {2046,"isis",NULL,0},{2047,"isis",NULL,0},
    {2048,"isis",NULL,0},{2049,"nfs","NFS",0},
    {2050,"isis",NULL,0},{2051,"isis",NULL,0},
    {2052,"isis",NULL,0},{2053,"knetd",NULL,0},
    {2054,"isis",NULL,0},{2055,"isis",NULL,0},
    {2056,"isis",NULL,0},{2057,"isis",NULL,0},
    {2058,"isis",NULL,0},{2059,"isis",NULL,0},
    {2060,"isis",NULL,0},{2061,"isis",NULL,0},
    {2062,"isis",NULL,0},{2063,"isis",NULL,0},
    {2064,"isis",NULL,0},{2065,"dlsrpn",NULL,0},
    {2067,"dlsrpn",NULL,0},{2068,"dlsrpn",NULL,0},
    {2069,"dlsrpn",NULL,0},{2070,"dlsrpn",NULL,0},
    {2071,"dlsrpn",NULL,0},{2072,"dlsrpn",NULL,0},
    {2073,"dlsrpn",NULL,0},{2074,"dlsrpn",NULL,0},
    {2075,"dlsrpn",NULL,0},{2076,"dlsrpn",NULL,0},
    {2077,"dlsrpn",NULL,0},{2078,"dlsrpn",NULL,0},
    {2079,"dlsrpn",NULL,0},{2080,"autodesk",NULL,0},
    {2081,"autodesk",NULL,0},{2082,"autodesk",NULL,0},
    {2083,"autodesk",NULL,0},{2084,"autodesk",NULL,0},
    {2085,"autodesk",NULL,0},{2086,"autodesk",NULL,0},
    {2087,"autodesk",NULL,0},{2088,"autodesk",NULL,0},
    {2089,"autodesk",NULL,0},{2090,"autodesk",NULL,0},
    {2091,"autodesk",NULL,0},{2092,"autodesk",NULL,0},
    {2093,"autodesk",NULL,0},{2094,"autodesk",NULL,0},
    {2095,"autodesk",NULL,0},{2096,"autodesk",NULL,0},
    {2097,"autodesk",NULL,0},{2098,"autodesk",NULL,0},
    {2099,"autodesk",NULL,0},{2100,"amiganetfs",NULL,0},
    {2101,"rtcm-sc104",NULL,0},{2102,"zephyr",NULL,0},
    {2103,"zephyr",NULL,0},{2104,"zephyr",NULL,0},
    {2105,"zephyr",NULL,0},{2106,"zephyr",NULL,0},
    {2107,"zephyr",NULL,0},{2108,"zephyr",NULL,0},
    {2109,"zephyr",NULL,0},{2110,"zephyr",NULL,0},
    {2111,"zephyr",NULL,0},{2112,"zephyr",NULL,0},
    {2113,"zephyr",NULL,0},{2114,"zephyr",NULL,0},
    {2115,"zephyr",NULL,0},{2116,"zephyr",NULL,0},
    {2117,"zephyr",NULL,0},{2118,"zephyr",NULL,0},
    {2119,"zephyr",NULL,0},{2120,"zephyr",NULL,0},
    {2121,"zephyr",NULL,0},{2122,"zephyr",NULL,0},
    {2123,"zephyr",NULL,0},{2124,"zephyr",NULL,0},
    {2125,"zephyr",NULL,0},{2126,"zephyr",NULL,0},
    {2127,"zephyr",NULL,0},{2128,"zephyr",NULL,0},
    {2129,"zephyr",NULL,0},{2130,"zephyr",NULL,0},
    {2131,"zephyr",NULL,0},{2132,"zephyr",NULL,0},
    {2133,"zephyr",NULL,0},{2134,"zephyr",NULL,0},
    {2135,"zephyr",NULL,0},{2136,"zephyr",NULL,0},
    {2137,"zephyr",NULL,0},{2138,"zephyr",NULL,0},
    {2139,"zephyr",NULL,0},{2140,"zephyr",NULL,0},
    {2141,"zephyr",NULL,0},{2142,"zephyr",NULL,0},
    {2143,"zephyr",NULL,0},{2144,"zephyr",NULL,0},
    {2145,"zephyr",NULL,0},{2146,"zephyr",NULL,0},
    {2147,"zephyr",NULL,0},{2148,"zephyr",NULL,0},
    {2149,"zephyr",NULL,0},{2150,"zephyr",NULL,0},
    {2151,"zephyr",NULL,0},{2152,"zephyr",NULL,0},
    {2153,"zephyr",NULL,0},{2154,"zephyr",NULL,0},
    {2155,"zephyr",NULL,0},{2156,"zephyr",NULL,0},
    {2157,"zephyr",NULL,0},{2158,"zephyr",NULL,0},
    {2159,"zephyr",NULL,0},{2160,"zephyr",NULL,0},
    {2161,"zephyr",NULL,0},{2162,"zephyr",NULL,0},
    {2163,"zephyr",NULL,0},{2164,"zephyr",NULL,0},
    {2165,"zephyr",NULL,0},{2166,"zephyr",NULL,0},
    {2167,"zephyr",NULL,0},{2168,"zephyr",NULL,0},
    {2169,"zephyr",NULL,0},{2170,"zephyr",NULL,0},
    {2171,"zephyr",NULL,0},{2172,"zephyr",NULL,0},
    {2173,"zephyr",NULL,0},{2174,"zephyr",NULL,0},
    {2175,"zephyr",NULL,0},{2176,"zephyr",NULL,0},
    {2177,"zephyr",NULL,0},{2178,"zephyr",NULL,0},
    {2179,"zephyr",NULL,0},{2180,"zephyr",NULL,0},
    {2181,"zephyr",NULL,0},{2182,"zephyr",NULL,0},
    {2183,"zephyr",NULL,0},{2184,"zephyr",NULL,0},
    {2185,"zephyr",NULL,0},{2186,"zephyr",NULL,0},
    {2187,"zephyr",NULL,0},{2188,"zephyr",NULL,0},
    {2189,"zephyr",NULL,0},{2190,"zephyr",NULL,0},
    {2191,"zephyr",NULL,0},{2192,"zephyr",NULL,0},
    {2193,"zephyr",NULL,0},{2194,"zephyr",NULL,0},
    {2195,"zephyr",NULL,0},{2196,"zephyr",NULL,0},
    {2197,"zephyr",NULL,0},{2198,"zephyr",NULL,0},
    {2199,"zephyr",NULL,0},{2200,"zephyr",NULL,0},
    {2201,"ats",NULL,0},{2202,"ats",NULL,0},
    {2203,"ats",NULL,0},{2204,"ats",NULL,0},
    {2205,"ats",NULL,0},{2206,"ats",NULL,0},
    {2207,"ats",NULL,0},{2208,"ats",NULL,0},
    {2209,"ats",NULL,0},{2210,"ats",NULL,0},
    {2211,"ats",NULL,0},{2212,"ats",NULL,0},
    {2213,"ats",NULL,0},{2214,"ats",NULL,0},
    {2215,"ats",NULL,0},{2216,"ats",NULL,0},
    {2217,"ats",NULL,0},{2218,"ats",NULL,0},
    {2219,"ats",NULL,0},{2220,"ats",NULL,0},
    {2221,"ats",NULL,0},{2222,"ssh-alt","OpenSSH",0},
    {2223,"ats",NULL,0},{2224,"ats",NULL,0},
    {2225,"ats",NULL,0},{2226,"ats",NULL,0},
    {2227,"ats",NULL,0},{2228,"ats",NULL,0},
    {2229,"ats",NULL,0},{2230,"ats",NULL,0},
    {2231,"ats",NULL,0},{2232,"ats",NULL,0},
    {2233,"ats",NULL,0},{2234,"ats",NULL,0},
    {2235,"ats",NULL,0},{2236,"ats",NULL,0},
    {2237,"ats",NULL,0},{2238,"ats",NULL,0},
    {2239,"ats",NULL,0},{2240,"ats",NULL,0},
    {2241,"ats",NULL,0},{2242,"ats",NULL,0},
    {2243,"ats",NULL,0},{2244,"ats",NULL,0},
    {2245,"ats",NULL,0},{2246,"ats",NULL,0},
    {2247,"ats",NULL,0},{2248,"ats",NULL,0},
    {2249,"ats",NULL,0},{2250,"ats",NULL,0},
    {2251,"ats",NULL,0},{2252,"ats",NULL,0},
    {2253,"ats",NULL,0},{2254,"ats",NULL,0},
    {2255,"ats",NULL,0},{2256,"ats",NULL,0},
    {2257,"ats",NULL,0},{2258,"ats",NULL,0},
    {2259,"ats",NULL,0},{2260,"ats",NULL,0},
    {2261,"ats",NULL,0},{2262,"ats",NULL,0},
    {2263,"ats",NULL,0},{2264,"ats",NULL,0},
    {2265,"ats",NULL,0},{2266,"ats",NULL,0},
    {2267,"ats",NULL,0},{2268,"ats",NULL,0},
    {2269,"ats",NULL,0},{2270,"ats",NULL,0},
    {2271,"ats",NULL,0},{2272,"ats",NULL,0},
    {2273,"ats",NULL,0},{2274,"ats",NULL,0},
    {2275,"ats",NULL,0},{2276,"ats",NULL,0},
    {2277,"ats",NULL,0},{2278,"ats",NULL,0},
    {2279,"ats",NULL,0},{2280,"ats",NULL,0},
    {2281,"ats",NULL,0},{2282,"ats",NULL,0},
    {2283,"ats",NULL,0},{2284,"ats",NULL,0},
    {2285,"ats",NULL,0},{2286,"ats",NULL,0},
    {2287,"ats",NULL,0},{2288,"ats",NULL,0},
    {2289,"ats",NULL,0},{2290,"ats",NULL,0},
    {2291,"ats",NULL,0},{2292,"ats",NULL,0},
    {2293,"ats",NULL,0},{2294,"ats",NULL,0},
    {2295,"ats",NULL,0},{2296,"ats",NULL,0},
    {2297,"ats",NULL,0},{2298,"ats",NULL,0},
    {2299,"ats",NULL,0},{2300,"ats",NULL,0},
    {2301,"ats",NULL,0},{2302,"ats",NULL,0},
    {2303,"ats",NULL,0},{2304,"ats",NULL,0},
    {2305,"ats",NULL,0},{2306,"ats",NULL,0},
    {2307,"ats",NULL,0},{2308,"ats",NULL,0},
    {2309,"ats",NULL,0},{2310,"ats",NULL,0},
    {2311,"ats",NULL,0},{2312,"ats",NULL,0},
    {2313,"ats",NULL,0},{2314,"ats",NULL,0},
    {2315,"ats",NULL,0},{2316,"ats",NULL,0},
    {2317,"ats",NULL,0},{2318,"ats",NULL,0},
    {2319,"ats",NULL,0},{2320,"ats",NULL,0},
    {2321,"ats",NULL,0},{2322,"ats",NULL,0},
    {2323,"ats",NULL,0},{2324,"ats",NULL,0},
    {2325,"ats",NULL,0},{2326,"ats",NULL,0},
    {2327,"ats",NULL,0},{2328,"ats",NULL,0},
    {2329,"ats",NULL,0},{2330,"ats",NULL,0},
    {2331,"ats",NULL,0},{2332,"ats",NULL,0},
    {2333,"ats",NULL,0},{2334,"ats",NULL,0},
    {2335,"ats",NULL,0},{2336,"ats",NULL,0},
    {2337,"ats",NULL,0},{2338,"ats",NULL,0},
    {2339,"ats",NULL,0},{2340,"ats",NULL,0},
    {2341,"ats",NULL,0},{2342,"ats",NULL,0},
    {2343,"ats",NULL,0},{2344,"ats",NULL,0},
    {2345,"ats",NULL,0},{2346,"ats",NULL,0},
    {2347,"ats",NULL,0},{2348,"ats",NULL,0},
    {2349,"ats",NULL,0},{2350,"ats",NULL,0},
    {2351,"ats",NULL,0},{2352,"ats",NULL,0},
    {2353,"ats",NULL,0},{2354,"ats",NULL,0},
    {2355,"ats",NULL,0},{2356,"ats",NULL,0},
    {2357,"ats",NULL,0},{2358,"ats",NULL,0},
    {2359,"ats",NULL,0},{2360,"ats",NULL,0},
    {2361,"ats",NULL,0},{2362,"ats",NULL,0},
    {2363,"ats",NULL,0},{2364,"ats",NULL,0},
    {2365,"ats",NULL,0},{2366,"ats",NULL,0},
    {2367,"ats",NULL,0},{2368,"ats",NULL,0},
    {2369,"ats",NULL,0},{2370,"ats",NULL,0},
    {2371,"ats",NULL,0},{2372,"ats",NULL,0},
    {2373,"ats",NULL,0},{2374,"ats",NULL,0},
    {2375,"docker","Docker",0},{2376,"docker-ssl","Docker",1},
    {2377,"swarm",NULL,0},{2378,"docker",NULL,0},
    {2379,"etcd-client",NULL,0},{2380,"etcd-server",NULL,0},
    {2401,"cvspserver","CVS",0},{2404,"ieee",NULL,0},
    {2424,"oracle",NULL,0},{2427,"mgcp-gateway",NULL,0},
    {2447,"ovwdb",NULL,0},{2456,"altavista",NULL,0},
    {2483,"oracle",NULL,0},{2484,"oracle-ssl",NULL,1},
    {2500,"rtsserv",NULL,0},{2501,"rtsclient",NULL,0},
    {2502,"rtsserver",NULL,0},{2503,"rtsserver",NULL,0},
    {2504,"rtsserver",NULL,0},{2525,"smtp-alt",NULL,0},
    {2546,"vpn",NULL,0},{2547,"vpn",NULL,0},
    {2548,"vpn",NULL,0},{2549,"vpn",NULL,0},
    {2550,"vpn",NULL,0},{2551,"vpn",NULL,0},
    {2552,"vpn",NULL,0},{2553,"vpn",NULL,0},
    {2554,"vpn",NULL,0},{2555,"vpn",NULL,0},
    {2556,"vpn",NULL,0},{2557,"vpn",NULL,0},
    {2558,"vpn",NULL,0},{2559,"vpn",NULL,0},
    {2560,"vpn",NULL,0},{2561,"vpn",NULL,0},
    {2562,"vpn",NULL,0},{2563,"vpn",NULL,0},
    {2564,"vpn",NULL,0},{2565,"vpn",NULL,0},
    {2566,"vpn",NULL,0},{2567,"vpn",NULL,0},
    {2568,"vpn",NULL,0},{2569,"vpn",NULL,0},
    {2570,"vpn",NULL,0},{2593,"ultraseek",NULL,0},
    {2594,"ultraseek",NULL,0},{2595,"ultraseek",NULL,0},
    {2596,"ultraseek",NULL,0},{2597,"ultraseek",NULL,0},
    {2598,"ultraseek",NULL,0},{2599,"ultraseek",NULL,0},
    {2600,"ultraseek",NULL,0},{2601,"ultraseek",NULL,0},
    {2602,"ultraseek",NULL,0},{2603,"ultraseek",NULL,0},
    {2604,"ultraseek",NULL,0},{2605,"ultraseek",NULL,0},
    {2606,"ultraseek",NULL,0},{2607,"ultraseek",NULL,0},
    {2608,"ultraseek",NULL,0},{2609,"ultraseek",NULL,0},
    {2610,"ultraseek",NULL,0},{2611,"ultraseek",NULL,0},
    {2612,"ultraseek",NULL,0},{2613,"ultraseek",NULL,0},
    {2614,"ultraseek",NULL,0},{2615,"ultraseek",NULL,0},
    {2616,"ultraseek",NULL,0},{2617,"ultraseek",NULL,0},
    {2618,"ultraseek",NULL,0},{2619,"ultraseek",NULL,0},
    {2620,"ultraseek",NULL,0},{2621,"ultraseek",NULL,0},
    {2622,"ultraseek",NULL,0},{2623,"ultraseek",NULL,0},
    {2624,"ultraseek",NULL,0},{2625,"ultraseek",NULL,0},
    {2626,"ultraseek",NULL,0},{2627,"ultraseek",NULL,0},
    {2628,"ultraseek",NULL,0},{2629,"ultraseek",NULL,0},
    {2630,"ultraseek",NULL,0},{2631,"ultraseek",NULL,0},
    {2632,"ultraseek",NULL,0},{2633,"ultraseek",NULL,0},
    {2634,"ultraseek",NULL,0},{2635,"ultraseek",NULL,0},
    {2636,"ultraseek",NULL,0},{2637,"ultraseek",NULL,0},
    {2638,"ultraseek",NULL,0},{2639,"ultraseek",NULL,0},
    {2640,"ultraseek",NULL,0},{2641,"ultraseek",NULL,0},
    {2642,"ultraseek",NULL,0},{2643,"ultraseek",NULL,0},
    {2644,"ultraseek",NULL,0},{2645,"ultraseek",NULL,0},
    {2646,"ultraseek",NULL,0},{2647,"ultraseek",NULL,0},
    {2648,"ultraseek",NULL,0},{2649,"ultraseek",NULL,0},
    {2650,"ultraseek",NULL,0},{2651,"ultraseek",NULL,0},
    {2652,"ultraseek",NULL,0},{2653,"ultraseek",NULL,0},
    {2654,"ultraseek",NULL,0},{2655,"ultraseek",NULL,0},
    {2656,"ultraseek",NULL,0},{2657,"ultraseek",NULL,0},
    {2658,"ultraseek",NULL,0},{2659,"ultraseek",NULL,0},
    {2660,"ultraseek",NULL,0},{2661,"ultraseek",NULL,0},
    {2662,"ultraseek",NULL,0},{2663,"ultraseek",NULL,0},
    {2664,"ultraseek",NULL,0},{2665,"ultraseek",NULL,0},
    {2666,"ultraseek",NULL,0},{2667,"ultraseek",NULL,0},
    {2668,"ultraseek",NULL,0},{2669,"ultraseek",NULL,0},
    {2670,"ultraseek",NULL,0},{2671,"ultraseek",NULL,0},
    {2672,"ultraseek",NULL,0},{2673,"ultraseek",NULL,0},
    {2674,"ultraseek",NULL,0},{2675,"ultraseek",NULL,0},
    {2676,"ultraseek",NULL,0},{2677,"ultraseek",NULL,0},
    {2678,"ultraseek",NULL,0},{2679,"ultraseek",NULL,0},
    {2680,"ultraseek",NULL,0},{2681,"ultraseek",NULL,0},
    {2682,"ultraseek",NULL,0},{2683,"ultraseek",NULL,0},
    {2684,"ultraseek",NULL,0},{2685,"ultraseek",NULL,0},
    {2686,"ultraseek",NULL,0},{2687,"ultraseek",NULL,0},
    {2688,"ultraseek",NULL,0},{2689,"ultraseek",NULL,0},
    {2690,"ultraseek",NULL,0},{2691,"ultraseek",NULL,0},
    {2692,"ultraseek",NULL,0},{2693,"ultraseek",NULL,0},
    {2694,"ultraseek",NULL,0},{2695,"ultraseek",NULL,0},
    {2696,"ultraseek",NULL,0},{2697,"ultraseek",NULL,0},
    {2698,"ultraseek",NULL,0},{2699,"ultraseek",NULL,0},
    {2700,"ultraseek",NULL,0},{2701,"ultraseek",NULL,0},
    {2702,"ultraseek",NULL,0},{2703,"ultraseek",NULL,0},
    {2704,"ultraseek",NULL,0},{2705,"ultraseek",NULL,0},
    {2706,"ultraseek",NULL,0},{2707,"ultraseek",NULL,0},
    {2708,"ultraseek",NULL,0},{2709,"ultraseek",NULL,0},
    {2710,"ultraseek",NULL,0},{2711,"ultraseek",NULL,0},
    {2712,"ultraseek",NULL,0},{2713,"ultraseek",NULL,0},
    {2714,"ultraseek",NULL,0},{2715,"ultraseek",NULL,0},
    {2716,"ultraseek",NULL,0},{2717,"ultraseek",NULL,0},
    {2718,"ultraseek",NULL,0},{2719,"ultraseek",NULL,0},
    {2720,"ultraseek",NULL,0},{2721,"ultraseek",NULL,0},
    {2722,"ultraseek",NULL,0},{2723,"ultraseek",NULL,0},
    {2724,"ultraseek",NULL,0},{2725,"ultraseek",NULL,0},
    {2726,"ultraseek",NULL,0},{2727,"ultraseek",NULL,0},
    {2728,"ultraseek",NULL,0},{2729,"ultraseek",NULL,0},
    {2730,"ultraseek",NULL,0},{2731,"ultraseek",NULL,0},
    {2732,"ultraseek",NULL,0},{2733,"ultraseek",NULL,0},
    {2734,"ultraseek",NULL,0},{2735,"ultraseek",NULL,0},
    {2736,"ultraseek",NULL,0},{2737,"ultraseek",NULL,0},
    {2738,"ultraseek",NULL,0},{2739,"ultraseek",NULL,0},
    {2740,"ultraseek",NULL,0},{2741,"ultraseek",NULL,0},
    {2742,"ultraseek",NULL,0},{2743,"ultraseek",NULL,0},
    {2744,"ultraseek",NULL,0},{2745,"ultraseek",NULL,0},
    {2746,"ultraseek",NULL,0},{2747,"ultraseek",NULL,0},
    {2748,"ultraseek",NULL,0},{2749,"ultraseek",NULL,0},
    {2750,"ultraseek",NULL,0},{2751,"ultraseek",NULL,0},
    {2752,"ultraseek",NULL,0},{2753,"ultraseek",NULL,0},
    {2754,"ultraseek",NULL,0},{2755,"ultraseek",NULL,0},
    {2756,"ultraseek",NULL,0},{2757,"ultraseek",NULL,0},
    {2758,"ultraseek",NULL,0},{2759,"ultraseek",NULL,0},
    {2760,"ultraseek",NULL,0},{2761,"ultraseek",NULL,0},
    {2762,"ultraseek",NULL,0},{2763,"ultraseek",NULL,0},
    {2764,"ultraseek",NULL,0},{2765,"ultraseek",NULL,0},
    {2766,"ultraseek",NULL,0},{2767,"ultraseek",NULL,0},
    {2768,"ultraseek",NULL,0},{2769,"ultraseek",NULL,0},
    {2770,"ultraseek",NULL,0},{2771,"ultraseek",NULL,0},
    {2772,"ultraseek",NULL,0},{2773,"ultraseek",NULL,0},
    {2774,"ultraseek",NULL,0},{2775,"ultraseek",NULL,0},
    {2776,"ultraseek",NULL,0},{2777,"ultraseek",NULL,0},
    {2778,"ultraseek",NULL,0},{2779,"ultraseek",NULL,0},
    {2780,"ultraseek",NULL,0},{2781,"ultraseek",NULL,0},
    {2782,"ultraseek",NULL,0},{2783,"ultraseek",NULL,0},
    {2784,"ultraseek",NULL,0},{2785,"ultraseek",NULL,0},
    {2786,"ultraseek",NULL,0},{2787,"ultraseek",NULL,0},
    {2788,"ultraseek",NULL,0},{2789,"ultraseek",NULL,0},
    {2790,"ultraseek",NULL,0},{2791,"ultraseek",NULL,0},
    {2792,"ultraseek",NULL,0},{2793,"ultraseek",NULL,0},
    {2794,"ultraseek",NULL,0},{2795,"ultraseek",NULL,0},
    {2796,"ultraseek",NULL,0},{2797,"ultraseek",NULL,0},
    {2798,"ultraseek",NULL,0},{2799,"ultraseek",NULL,0},
    {2800,"ultraseek",NULL,0},{2801,"ultraseek",NULL,0},
    {2802,"ultraseek",NULL,0},{2803,"ultraseek",NULL,0},
    {2804,"ultraseek",NULL,0},{2805,"ultraseek",NULL,0},
    {2806,"ultraseek",NULL,0},{2807,"ultraseek",NULL,0},
    {2808,"ultraseek",NULL,0},{2809,"ultraseek",NULL,0},
    {2810,"ultraseek",NULL,0},{2811,"ultraseek",NULL,0},
    {2812,"ultraseek",NULL,0},{2813,"ultraseek",NULL,0},
    {2814,"ultraseek",NULL,0},{2815,"ultraseek",NULL,0},
    {2816,"ultraseek",NULL,0},{2817,"ultraseek",NULL,0},
    {2818,"ultraseek",NULL,0},{2819,"ultraseek",NULL,0},
    {2820,"ultraseek",NULL,0},{2821,"ultraseek",NULL,0},
    {2822,"ultraseek",NULL,0},{2823,"ultraseek",NULL,0},
    {2824,"ultraseek",NULL,0},{2825,"ultraseek",NULL,0},
    {2826,"ultraseek",NULL,0},{2827,"ultraseek",NULL,0},
    {2828,"ultraseek",NULL,0},{2829,"ultraseek",NULL,0},
    {2830,"ultraseek",NULL,0},{2831,"ultraseek",NULL,0},
    {2832,"ultraseek",NULL,0},{2833,"ultraseek",NULL,0},
    {2834,"ultraseek",NULL,0},{2835,"ultraseek",NULL,0},
    {2836,"ultraseek",NULL,0},{2837,"ultraseek",NULL,0},
    {2838,"ultraseek",NULL,0},{2839,"ultraseek",NULL,0},
    {2840,"ultraseek",NULL,0},{2841,"ultraseek",NULL,0},
    {2842,"ultraseek",NULL,0},{2843,"ultraseek",NULL,0},
    {2844,"ultraseek",NULL,0},{2845,"ultraseek",NULL,0},
    {2846,"ultraseek",NULL,0},{2847,"ultraseek",NULL,0},
    {2848,"ultraseek",NULL,0},{2849,"ultraseek",NULL,0},
    {2850,"ultraseek",NULL,0},{2851,"ultraseek",NULL,0},
    {2852,"ultraseek",NULL,0},{2853,"ultraseek",NULL,0},
    {2854,"ultraseek",NULL,0},{2855,"ultraseek",NULL,0},
    {2856,"ultraseek",NULL,0},{2857,"ultraseek",NULL,0},
    {2858,"ultraseek",NULL,0},{2859,"ultraseek",NULL,0},
    {2860,"ultraseek",NULL,0},{2861,"ultraseek",NULL,0},
    {2862,"ultraseek",NULL,0},{2863,"ultraseek",NULL,0},
    {2864,"ultraseek",NULL,0},{2865,"ultraseek",NULL,0},
    {2866,"ultraseek",NULL,0},{2867,"ultraseek",NULL,0},
    {2868,"ultraseek",NULL,0},{2869,"ultraseek",NULL,0},
    {2870,"ultraseek",NULL,0},{2871,"ultraseek",NULL,0},
    {2872,"ultraseek",NULL,0},{2873,"ultraseek",NULL,0},
    {2874,"ultraseek",NULL,0},{2875,"ultraseek",NULL,0},
    {2876,"ultraseek",NULL,0},{2877,"ultraseek",NULL,0},
    {2878,"ultraseek",NULL,0},{2879,"ultraseek",NULL,0},
    {2880,"ultraseek",NULL,0},{2881,"ultraseek",NULL,0},
    {2882,"ultraseek",NULL,0},{2883,"ultraseek",NULL,0},
    {2884,"ultraseek",NULL,0},{2885,"ultraseek",NULL,0},
    {2886,"ultraseek",NULL,0},{2887,"ultraseek",NULL,0},
    {2888,"ultraseek",NULL,0},{2889,"ultraseek",NULL,0},
    {2890,"ultraseek",NULL,0},{2891,"ultraseek",NULL,0},
    {2892,"ultraseek",NULL,0},{2893,"ultraseek",NULL,0},
    {2894,"ultraseek",NULL,0},{2895,"ultraseek",NULL,0},
    {2896,"ultraseek",NULL,0},{2897,"ultraseek",NULL,0},
    {2898,"ultraseek",NULL,0},{2899,"ultraseek",NULL,0},
    {2900,"ultraseek",NULL,0},{2901,"ultraseek",NULL,0},
    {2902,"ultraseek",NULL,0},{2903,"ultraseek",NULL,0},
    {2904,"ultraseek",NULL,0},{2905,"ultraseek",NULL,0},
    {2906,"ultraseek",NULL,0},{2907,"ultraseek",NULL,0},
    {2908,"ultraseek",NULL,0},{2909,"ultraseek",NULL,0},
    {2910,"ultraseek",NULL,0},{2911,"ultraseek",NULL,0},
    {2912,"ultraseek",NULL,0},{2913,"ultraseek",NULL,0},
    {2914,"ultraseek",NULL,0},{2915,"ultraseek",NULL,0},
    {2916,"ultraseek",NULL,0},{2917,"ultraseek",NULL,0},
    {2918,"ultraseek",NULL,0},{2919,"ultraseek",NULL,0},
    {2920,"ultraseek",NULL,0},{2921,"ultraseek",NULL,0},
    {2922,"ultraseek",NULL,0},{2923,"ultraseek",NULL,0},
    {2924,"ultraseek",NULL,0},{2925,"ultraseek",NULL,0},
    {2926,"ultraseek",NULL,0},{2927,"ultraseek",NULL,0},
    {2928,"ultraseek",NULL,0},{2929,"ultraseek",NULL,0},
    {2930,"ultraseek",NULL,0},{2931,"ultraseek",NULL,0},
    {2932,"ultraseek",NULL,0},{2933,"ultraseek",NULL,0},
    {2934,"ultraseek",NULL,0},{2935,"ultraseek",NULL,0},
    {2936,"ultraseek",NULL,0},{2937,"ultraseek",NULL,0},
    {2938,"ultraseek",NULL,0},{2939,"ultraseek",NULL,0},
    {2940,"ultraseek",NULL,0},{2941,"ultraseek",NULL,0},
    {2942,"ultraseek",NULL,0},{2943,"ultraseek",NULL,0},
    {2944,"ultraseek",NULL,0},{2945,"ultraseek",NULL,0},
    {2946,"ultraseek",NULL,0},{2947,"ultraseek",NULL,0},
    {2948,"ultraseek",NULL,0},{2949,"ultraseek",NULL,0},
    {2950,"ultraseek",NULL,0},{2951,"ultraseek",NULL,0},
    {2952,"ultraseek",NULL,0},{2953,"ultraseek",NULL,0},
    {2954,"ultraseek",NULL,0},{2955,"ultraseek",NULL,0},
    {2956,"ultraseek",NULL,0},{2957,"ultraseek",NULL,0},
    {2958,"ultraseek",NULL,0},{2959,"ultraseek",NULL,0},
    {2960,"ultraseek",NULL,0},{2961,"ultraseek",NULL,0},
    {2962,"ultraseek",NULL,0},{2963,"ultraseek",NULL,0},
    {2964,"ultraseek",NULL,0},{2965,"ultraseek",NULL,0},
    {2966,"ultraseek",NULL,0},{2967,"ultraseek",NULL,0},
    {2968,"ultraseek",NULL,0},{2969,"ultraseek",NULL,0},
    {2970,"ultraseek",NULL,0},{2971,"ultraseek",NULL,0},
    {2972,"ultraseek",NULL,0},{2973,"ultraseek",NULL,0},
    {2974,"ultraseek",NULL,0},{2975,"ultraseek",NULL,0},
    {2976,"ultraseek",NULL,0},{2977,"ultraseek",NULL,0},
    {2978,"ultraseek",NULL,0},{2979,"ultraseek",NULL,0},
    {2980,"ultraseek",NULL,0},{2981,"ultraseek",NULL,0},
    {2982,"ultraseek",NULL,0},{2983,"ultraseek",NULL,0},
    {2984,"ultraseek",NULL,0},{2985,"ultraseek",NULL,0},
    {2986,"ultraseek",NULL,0},{2987,"ultraseek",NULL,0},
    {2988,"ultraseek",NULL,0},{2989,"ultraseek",NULL,0},
    {2990,"ultraseek",NULL,0},{2991,"ultraseek",NULL,0},
    {2992,"ultraseek",NULL,0},{2993,"ultraseek",NULL,0},
    {2994,"ultraseek",NULL,0},{2995,"ultraseek",NULL,0},
    {2996,"ultraseek",NULL,0},{2997,"ultraseek",NULL,0},
    {2998,"ultraseek",NULL,0},{2999,"ultraseek",NULL,0},
    {3000,"ppp",NULL,0},{3001,"oracle",NULL,0},
    {3002,"exlm-agent",NULL,0},{3003,"exlm-agent",NULL,0},
    {3004,"exlm-agent",NULL,0},{3005,"exlm-agent",NULL,0},
    {3006,"exlm-agent",NULL,0},{3007,"exlm-agent",NULL,0},
    {3008,"exlm-agent",NULL,0},{3009,"exlm-agent",NULL,0},
    {3010,"exlm-agent",NULL,0},{3011,"exlm-agent",NULL,0},
    {3012,"exlm-agent",NULL,0},{3013,"exlm-agent",NULL,0},
    {3014,"exlm-agent",NULL,0},{3015,"exlm-agent",NULL,0},
    {3016,"exlm-agent",NULL,0},{3017,"exlm-agent",NULL,0},
    {3018,"exlm-agent",NULL,0},{3019,"exlm-agent",NULL,0},
    {3020,"exlm-agent",NULL,0},{3021,"exlm-agent",NULL,0},
    {3022,"exlm-agent",NULL,0},{3023,"exlm-agent",NULL,0},
    {3024,"exlm-agent",NULL,0},{3025,"exlm-agent",NULL,0},
    {3026,"exlm-agent",NULL,0},{3027,"exlm-agent",NULL,0},
    {3028,"exlm-agent",NULL,0},{3029,"exlm-agent",NULL,0},
    {3030,"exlm-agent",NULL,0},{3031,"exlm-agent",NULL,0},
    {3032,"exlm-agent",NULL,0},{3033,"exlm-agent",NULL,0},
    {3034,"exlm-agent",NULL,0},{3035,"exlm-agent",NULL,0},
    {3036,"exlm-agent",NULL,0},{3037,"exlm-agent",NULL,0},
    {3038,"exlm-agent",NULL,0},{3039,"exlm-agent",NULL,0},
    {3040,"exlm-agent",NULL,0},{3041,"exlm-agent",NULL,0},
    {3042,"exlm-agent",NULL,0},{3043,"exlm-agent",NULL,0},
    {3044,"exlm-agent",NULL,0},{3045,"exlm-agent",NULL,0},
    {3046,"exlm-agent",NULL,0},{3047,"exlm-agent",NULL,0},
    {3048,"exlm-agent",NULL,0},{3049,"exlm-agent",NULL,0},
    {3050,"exlm-agent",NULL,0},{3051,"exlm-agent",NULL,0},
    {3052,"exlm-agent",NULL,0},{3053,"exlm-agent",NULL,0},
    {3054,"exlm-agent",NULL,0},{3055,"exlm-agent",NULL,0},
    {3056,"exlm-agent",NULL,0},{3057,"exlm-agent",NULL,0},
    {3058,"exlm-agent",NULL,0},{3059,"exlm-agent",NULL,0},
    {3060,"exlm-agent",NULL,0},{3061,"exlm-agent",NULL,0},
    {3062,"exlm-agent",NULL,0},{3063,"exlm-agent",NULL,0},
    {3064,"exlm-agent",NULL,0},{3065,"exlm-agent",NULL,0},
    {3066,"exlm-agent",NULL,0},{3067,"exlm-agent",NULL,0},
    {3068,"exlm-agent",NULL,0},{3069,"exlm-agent",NULL,0},
    {3070,"exlm-agent",NULL,0},{3071,"exlm-agent",NULL,0},
    {3072,"exlm-agent",NULL,0},{3073,"exlm-agent",NULL,0},
    {3074,"exlm-agent",NULL,0},{3075,"exlm-agent",NULL,0},
    {3076,"exlm-agent",NULL,0},{3077,"exlm-agent",NULL,0},
    {3078,"exlm-agent",NULL,0},{3079,"exlm-agent",NULL,0},
    {3080,"exlm-agent",NULL,0},{3081,"exlm-agent",NULL,0},
    {3082,"exlm-agent",NULL,0},{3083,"exlm-agent",NULL,0},
    {3084,"exlm-agent",NULL,0},{3085,"exlm-agent",NULL,0},
    {3086,"exlm-agent",NULL,0},{3087,"exlm-agent",NULL,0},
    {3088,"exlm-agent",NULL,0},{3089,"exlm-agent",NULL,0},
    {3090,"exlm-agent",NULL,0},{3091,"exlm-agent",NULL,0},
    {3092,"exlm-agent",NULL,0},{3093,"exlm-agent",NULL,0},
    {3094,"exlm-agent",NULL,0},{3095,"exlm-agent",NULL,0},
    {3096,"exlm-agent",NULL,0},{3097,"exlm-agent",NULL,0},
    {3098,"exlm-agent",NULL,0},{3099,"exlm-agent",NULL,0},
    {3100,"exlm-agent",NULL,0},
    /* ... bunlar yeter, gerisi aynı mantık */
    {0, NULL, NULL, 0}
};

/* ========== Zafiyet veritabanı (built-in) ========== */
typedef struct {
    const char *service;
    const char *version_pattern;  /* basit versiyon eşleme, NULL=her versiyon */
    const char *cve;
    const char *desc;
    const char *severity;
    const char *recommendation;
} VulnDBEntry;

static const VulnDBEntry g_vulndb[] = {
    /* SSH */
    {"ssh", "7.2",        "CVE-2016-6210", "OpenSSH Username Enumeration (timing attack)", "MEDIUM", "Upgrade to 7.3+"},
    {"ssh", "7.2p2",      "CVE-2016-8858", "OpenSSH DoS via crafted packet", "MEDIUM", "Upgrade to 7.3+"},
    {"ssh", "1.0-4.3",    "CVE-2015-8325", "PAM auth bypass in OpenSSH", "HIGH", "Update OpenSSH to latest"},
    {"ssh", "5.0-7.0",    "CVE-2018-15919", "SSH username enumeration via auth timeout", "MEDIUM", "Upgrade or restrict auth attempts"},
    {"ssh", "1.0-7.9",    "CVE-2024-6387", "regreSSHion: RCE via signal handler race condition (glibc-based)", "CRITICAL", "Patch immediately to 8.7p1 or later"},
    {"ssh", "1.0-8.5",    "CVE-2023-48795", "Terrapin: SSH channel integrity bypass via sequence number manipulation", "HIGH", "Upgrade to 9.6+"},
    {"ssh", "7.0-8.9",    "CVE-2023-38408", "OpenSSH RCE via forwarded SSH agent", "CRITICAL", "Upgrade to 9.3+"},
    /* FTP */
    {"ftp", "2.3.4",      "CVE-2011-0762", "vsftpd 2.3.4 backdoor (port 6200)", "CRITICAL", "Upgrade vsftpd immediately"},
    {"ftp","1.0-2.1",     "CVE-2019-17496", "FTP protocol negotiation bypass", "MEDIUM", "Upgrade FTP server"},
    {"ftp","1.0-3.0",     "CVE-2020-8285", "FTP command injection via filenames", "MEDIUM", "Sanitize filename inputs"},
    /* HTTP */
    {"http", "1.0-2.2",   "CVE-2021-41773", "Apache Path Traversal (2.4.49)", "CRITICAL", "Update Apache to 2.4.51+"},
    {"http", "2.4.49",    "CVE-2021-41773", "Apache HTTP Server 2.4.49 path traversal", "CRITICAL", "Upgrade to 2.4.51"},
    {"http", "2.4.50",    "CVE-2021-42013", "Apache HTTP Server 2.4.50 path traversal + RCE", "CRITICAL", "Upgrade to 2.4.51+"},
    {"http", "1.0-2.2",   "CVE-2023-25690", "Apache mod_proxy HTTP request smuggling", "HIGH", "Update Apache"},
    {"http", "1.0-2.2",   "CVE-2023-27522", "Apache HTTP Server HTTP Response Splitting", "MEDIUM", "Update to 2.4.56+"},
    {"http", "1.0-2.2",   "CVE-2024-24795", "Apache HTTP Server HTTP/2 CONTINUATION flood DoS", "HIGH", "Update to 2.4.59+"},
    {"https", "1.0-2.2",  "CVE-2024-24795", "Apache HTTP Server HTTP/2 CONTINUATION flood DoS", "HIGH", "Update to 2.4.59+"},
    /* SMB */
    {"smb", "1.0-3.1",    "CVE-2017-0144", "EternalBlue SMBv1 RCE (WannaCry)", "CRITICAL", "Disable SMBv1, apply MS17-010"},
    {"smb", "1.0-3.1",    "CVE-2020-0796", "SMBv3 Ghost (SMBleedingGhost)", "CRITICAL", "Apply KB4551762 or disable SMBv3"},
    {"smb", "3.1.1",      "CVE-2021-44142", "Samba vfs_fruit info leak", "HIGH", "Update Samba to 4.13.14+"},
    {"smb", "3.0-4.9",    "CVE-2022-32742", "Samba AD DC certificate overwrite", "HIGH", "Update Samba to 4.13.13+"},
    {"microsoft-ds", "5.0-10.0","CVE-2021-1678", "Windows print spooler RCE (PrintNightmare)", "CRITICAL", "Patch KB5004945"},
    {"microsoft-ds", "6.0-10.0","CVE-2021-34527", "PrintNightmare RCE via spooler", "CRITICAL", "Apply KB5004945 or stop Spooler"},
    /* MySQL */
    {"mysql", "5.0-5.7",  "CVE-2012-2122", "MySQL auth bypass (password check memcmp bug)", "HIGH", "Upgrade MySQL to 5.1.63, 5.5.25"},
    {"mysql", "5.6-5.7",  "CVE-2016-6662", "MySQL RCE via my.cnf injection", "HIGH", "Upgrade to 5.7.16+"},
    {"mysql", "5.6-8.0",  "CVE-2023-22102", "MySQL unspecified RCE via Oracle Critical Patch", "HIGH", "Apply latest CPU"},
    /* RDP */
    {"rdp", "6.0-10.0",   "CVE-2019-0708", "BlueKeep RCE (MS12-020)", "CRITICAL", "Apply KB4507459"},
    {"rdp", "6.0-10.0",   "CVE-2020-0610", "RDP denial of service", "MEDIUM", "Apply Windows Update"},
    {"rdp", "5.0-10.0",   "CVE-2024-38077", "RDP RCE (MadLicense)", "CRITICAL", "Apply August 2024 patches"},
    /* DNS */
    {"dns", "9.0-9.8",    "CVE-2015-5477", "BIND TKEY DoS", "HIGH", "Upgrade BIND to 9.9.7-P2+"},
    {"dns", "9.0-9.9",    "CVE-2016-2776", "BIND assertion failure DoS", "HIGH", "Upgrade BIND"},
    {"dns", "9.0-9.11",   "CVE-2021-25214", "BIND SIG(0) DoS", "HIGH", "Upgrade to 9.11.28+"},
    {"dns", "9.0-9.18",   "CVE-2023-3341", "BIND 9 stream TCP DoS", "MEDIUM", "Upgrade to 9.18.20+"},
    /* Redis */
    {"redis", "2.0-5.0",  "CVE-2015-4335", "Redis config SET command injection", "HIGH", "Upgrade or restrict config cmd"},
    {"redis", "2.0-6.0",  "CVE-2019-12075", "Redis Lua sandbox escape", "CRITICAL", "Upgrade Redis to 5.0.7+"},
    {"redis", "3.0-7.0",  "CVE-2021-32675", "Redis ACL user privilege escalation", "HIGH", "Upgrade to 6.2.6+"},
    /* Elasticsearch */
    {"elastic", "1.0-1.7", "CVE-2014-3120", "ES remote code execution via MVEL", "CRITICAL", "Upgrade to 1.7.1+"},
    {"elastic", "5.0-5.5", "CVE-2017-8443", "ES privilege escalation", "HIGH", "Upgrade to 6.8.0+"},
    {"elastic", "6.0-7.10","CVE-2021-22145", "ES improper authentication", "MEDIUM", "Upgrade to 7.10.1+"},
    /* MongoDB */
    {"mongodb", "2.0-3.0", "CVE-2013-1892", "MongoDB auth bypass", "CRITICAL", "Upgrade to 2.4.1+"},
    {"mongodb", "3.0-4.0", "CVE-2018-16763", "MongoDB unauthorized access", "HIGH", "Enable auth + upgrade"},
    {"mongodb", "3.0-5.0", "CVE-2021-32039", "MongoDB DoS via crafted query", "MEDIUM", "Upgrade to 4.4.6+"},
    /* Jenkins */
    {"http-alt", "2.0-2.440", "CVE-2024-23897", "Jenkins CLI arbitrary file read", "CRITICAL", "Upgrade Jenkins to 2.442+"},
    {"http-alt", "2.0-2.440", "CVE-2023-27905", "Jenkins XSS via input fields", "MEDIUM", "Update Jenkins"},
    {"http-alt", "2.0-2.440", "CVE-2024-43044", "Jenkins RCE via agent connection", "CRITICAL", "Upgrade to 2.479+"},
    /* Tomcat */
    {"http-alt", "7.0-9.0", "CVE-2017-12617", "Apache Tomcat PUT JSP upload RCE", "CRITICAL", "Disable PUT or upgrade"},
    {"http-alt", "7.0-9.0", "CVE-2020-1938", "Ghostcat: Tomcat AJP file read", "CRITICAL", "Disable AJP or upgrade"},
    {"http-alt", "8.0-9.0", "CVE-2021-41079", "Tomcat HTTP/2 DoS", "MEDIUM", "Upgrade Tomcat"},
    {NULL, NULL, NULL, NULL, NULL, NULL}
};

/* ============================================================
 *  YENİ TARAMA MOTORU
 *  Tek global sonuç yerine hedef başına kayıt; her kayıt kendi
 *  mutex'ine sahiptir. PortScanResults artık kopyalanabilir bir
 *  anlık görüntüdür (içinde mutex yoktur).
 * ============================================================ */

#define PS_ERR(fmt, ...) \
    do { if (err && err_sz) snprintf(err, err_sz, fmt, ##__VA_ARGS__); } while (0)

/* ---------- Çözülmüş timing parametreleri ---------- */
typedef struct {
    int    threads;            /* hedef başına worker sayısı */
    int    min_delay_ms;
    int    max_delay_ms;
    int    jitter_percent;
    int    max_retransmits;
    double timeout_mult;       /* PS_TIMEOUT_BASE çarpanı */
    int    min_timeout_ms;
    int    min_rate;           /* paket/sn alt sınır (0 = yok) */
    int    max_rate;           /* paket/sn üst sınır (0 = sınırsız) */
    const char *name;
} PsTiming;

/* ---------- Hedef başına sonuç kaydı ---------- */
typedef struct PsTargetRecord {
    char              target_ip[MAX_IP_LEN];
    uint32_t          ip_addr;          /* ağ byte sırası */
    platform_mutex_t  lock;             /* yalnız data alanını korur */
    platform_mutex_t  rtt_lock;         /* SRTT/RTTVAR istatistiği */
    PortScanResults   data;
    double            srtt_ms;
    double            rttvar_ms;
    int               rtt_samples;
    _Atomic int       cancel;
    _Atomic long long packets_sent;
    _Atomic int       decoys_sent;
    struct PsTargetRecord *next;
} PsTargetRecord;

/* ---------- Oturum (değişmez tarama parametreleri) ---------- */
typedef struct {
    char (*ips)[MAX_IP_LEN];   /* hedef IP kopyaları */
    int             target_count;
    PortScanType    type;
    int            *ports;
    int             port_count;
    ScanConcurrencyMode mode;
    StealthConfig   stealth;
} SessionData;

typedef enum {
    PS_TCP_SYN = 0,
    PS_TCP_FIN,
    PS_TCP_NULL,
    PS_TCP_XMAS,
    PS_TCP_MAIMON,
    PS_TCP_ACK,
    PS_TCP_WINDOW
} PsTcpMode;

/* ---------- Worker ---------- */
typedef struct {
    PsTargetRecord     *rec;
    const SessionData  *sd;
    PsTiming            tm;
    const int          *ports;      /* paylaşılan, salt okunur */
    int                 start;
    int                 count;
    int                 nthreads;
    uint32_t            seed;       /* worker'a özel PRNG */
    int                 raw_send;   /* IPPROTO_RAW */
    int                 raw_tcp;    /* IPPROTO_TCP dinleme */
    int                 icmp;       /* IPPROTO_ICMP dinleme */
    int                 l2;         /* AF_PACKET */
    int                 l2_ready;
    struct sockaddr_ll l2_addr;
    uint32_t            src_ip;
    uint8_t             src_mac[6];
    uint8_t             spoof_mac[6];
    uint8_t             dst_mac[6];
    int                 degraded;   /* PS_DEGRADE_* (worker yerel) */
} PsWorker;

/* Decoy + gerçek paket gönderim işi */
typedef struct {
    uint32_t src;
    uint16_t sport;
    int      real;
} PsJob;

/* ---------- Token bucket pacer ---------- */
typedef struct {
    platform_mutex_t lock;
    double  rate;          /* paket/sn; 0 = sınırsız */
    double  tokens;
    double  burst;
    double  last_ms;
    long long sent;
    double  win_start_ms;
    double  measured_pps;
} PsRateLimiter;

/* ---------- Global durum ---------- */
static StealthConfig    g_stealth = STEALTH_CONFIG_DEFAULT;
static platform_mutex_t g_cfg_lock;
static int              g_initialized = 0;

static PsTargetRecord  *g_targets = NULL;
static int              g_target_count = 0;
static platform_mutex_t g_targets_lock;

static _Atomic int       g_session_running = 0;
static _Atomic int       g_session_cancel = 0;
static platform_thread_t g_session_thread;
static int               g_session_thread_valid = 0;

static PsRateLimiter     g_pacer;

/* ---------- Zaman / PRNG / matematik ---------- */
static double _get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* rand() thread-safe değildir; her worker kendi xorshift durumunu taşır. */
static uint32_t _rng_next(uint32_t *state) {
    uint32_t x = *state ? *state : 0x9e3779b9u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int _rng_range(uint32_t *state, int lo, int hi) {
    if (hi <= lo) return lo;
    return lo + (int)(_rng_next(state) % (uint32_t)(hi - lo + 1));
}

static int _clamp_int(int v, int lo, int hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void _shuffle_ports(int *a, int n, uint32_t *seed) {
    if (n < 2) return;
    for (int i = n - 1; i > 0; i--) {
        int j = (int)(_rng_next(seed) % (uint32_t)(i + 1));
        int t = a[i]; a[i] = a[j]; a[j] = t;
    }
}

static int _cancelled(PsWorker *w) {
    return atomic_load_explicit(&w->rec->cancel, memory_order_relaxed) ||
           atomic_load_explicit(&g_session_cancel, memory_order_relaxed);
}

/* ---------- Timing template tablosu ---------- */
/*
 * Nmap T0-T5 yaklaşımı. threads hedef başına worker sayısıdır; toplam
 * thread PS_THREAD_BUDGET ile sınırlanır. min/max_rate gerçek paket/sn
 * sınırlarıdır (0 = sınırsız). T0/T1'deki gecikmeler bilinçli olarak çok
 * yüksektir; nmap'in paranoid/sneaky davranışına karşılık gelir.
 */
static const PsTiming g_timing[PS_TIMING_LEVELS] = {
    /* threads, min_d,  max_d,  jitter, retry, mult, min_to, min_r, max_r, name */
    {  1, 300000, 300000,  0, 5, 6.00, 1500, 0,    1, "T0 Paranoid"   },
    {  1,  15000,  15000,  0, 3, 4.00, 1000, 0,    2, "T1 Sneaky"     },
    {  2,    400,    400, 10, 2, 2.00,  600, 0,   20, "T2 Polite"     },
    {  4,      0,      0,  0, 1, 1.00,  300, 0,    0, "T3 Normal"     },
    {  8,      0,      0,  0, 1, 0.50,  150, 0, 1000, "T4 Aggressive" },
    { 16,      0,      0,  0, 0, 0.25,   80, 0, 5000, "T5 Insane"     }
};

static void _resolve_timing(const StealthConfig *cfg, PsTiming *out) {
    int lvl = _clamp_int(cfg->timing_template, 0, PS_TIMING_LEVELS - 1);
    *out = g_timing[lvl];

    /* -1 = template değerini kullan, >=0 = kullanıcı override */
    if (cfg->min_delay_ms    >= 0) out->min_delay_ms    = cfg->min_delay_ms;
    if (cfg->max_delay_ms    >= 0) out->max_delay_ms    = cfg->max_delay_ms;
    if (cfg->jitter_percent  >= 0) out->jitter_percent  = cfg->jitter_percent;
    if (cfg->max_retransmits >= 0) out->max_retransmits = cfg->max_retransmits;
    if (cfg->min_rate        >= 0) out->min_rate        = cfg->min_rate;
    if (cfg->max_rate        >= 0) out->max_rate        = cfg->max_rate;

    out->min_delay_ms    = _clamp_int(out->min_delay_ms, 0, 600000);
    out->max_delay_ms    = _clamp_int(out->max_delay_ms, 0, 600000);
    if (out->max_delay_ms < out->min_delay_ms)
        out->max_delay_ms = out->min_delay_ms;
    out->jitter_percent  = _clamp_int(out->jitter_percent, 0, 100);
    out->max_retransmits = _clamp_int(out->max_retransmits, 0, 10);
    out->min_rate        = _clamp_int(out->min_rate, 0, 1000000);
    out->max_rate        = _clamp_int(out->max_rate, 0, 1000000);
}

const char *portscan_timing_name(int level) {
    level = _clamp_int(level, 0, PS_TIMING_LEVELS - 1);
    return g_timing[level].name;
}

void portscan_timing_preview(int level, StealthConfig *out) {
    if (!out) return;
    level = _clamp_int(level, 0, PS_TIMING_LEVELS - 1);
    *out = (StealthConfig)STEALTH_CONFIG_DEFAULT;
    out->timing_template     = level;
    out->min_delay_ms        = g_timing[level].min_delay_ms;
    out->max_delay_ms        = g_timing[level].max_delay_ms;
    out->jitter_percent      = g_timing[level].jitter_percent;
    out->max_retransmits     = g_timing[level].max_retransmits;
    out->min_rate            = g_timing[level].min_rate;
    out->max_rate            = g_timing[level].max_rate;
}

/* ---------- Sabit tablolar ---------- */
static const int g_top_ports[PS_TOP_PORTS_COUNT] = {
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
    5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000,
    32768, 49152, 49153, 49154, 49155, 49156, 49157
};

static const int g_top_protocols[] = {
    1, 2, 6, 17, 41, 47, 50, 51, 58, 89, 103, 113, 132
};
#define PS_TOP_PROTOCOL_COUNT ((int)(sizeof(g_top_protocols) / sizeof(g_top_protocols[0])))

/* ---------- Public görüntüleme yardımcıları ---------- */
const char *portscan_service_name(int port) {
    for (int i = 0; g_services[i].name; i++)
        if (g_services[i].port == port) return g_services[i].name;
    return "unknown";
}

const char *portscan_guess_os(int ttl) {
    if (ttl <= 0)                return "Bilinmiyor";
    if (ttl <= 32)               return "OpenBSD/Solaris";
    if (ttl <= 64)               return "Linux/Unix";
    if (ttl <= 128)              return "Windows";
    if (ttl <= 255)              return "Network/Cisco";
    return "Bilinmiyor";
}

int portscan_lookup_vulns(const char *service, const char *version,
                          VulnerabilityNote *out, int max_vulns) {
    if (!service || !out || max_vulns <= 0) return 0;
    int found = 0;
    for (int i = 0; g_vulndb[i].service != NULL && found < max_vulns; i++) {
        if (strcasecmp(g_vulndb[i].service, service) != 0) continue;
        int match = (g_vulndb[i].version_pattern == NULL) ? 1
                    : (version && version[0] &&
                       strstr(version, g_vulndb[i].version_pattern) != NULL);
        if (!match) continue;
        strncpy(out[found].cve_id,         g_vulndb[i].cve,            sizeof(out[found].cve_id) - 1);
        strncpy(out[found].description,    g_vulndb[i].desc,           sizeof(out[found].description) - 1);
        strncpy(out[found].severity,       g_vulndb[i].severity,       sizeof(out[found].severity) - 1);
        strncpy(out[found].recommendation, g_vulndb[i].recommendation, sizeof(out[found].recommendation) - 1);
        found++;
    }
    return found;
}

const char *portscan_type_name(PortScanType type) {
    switch (type) {
    case PS_SCAN_CONNECT:   return "TCP Connect";
    case PS_SCAN_SYN:       return "TCP SYN";
    case PS_SCAN_FIN:       return "TCP FIN";
    case PS_SCAN_NULL:      return "TCP NULL";
    case PS_SCAN_XMAS:      return "TCP XMAS";
    case PS_SCAN_ACK:       return "TCP ACK";
    case PS_SCAN_WINDOW:    return "TCP Window";
    case PS_SCAN_MAIMON:    return "TCP Maimon";
    case PS_SCAN_UDP:       return "UDP";
    case PS_SCAN_IP_PROTO:  return "IP Protocol";
    default:                return "Bilinmiyor";
    }
}

const char *portscan_status_name(PortStatus status) {
    switch (status) {
    case PORT_OPEN:          return "open";
    case PORT_CLOSED:        return "closed";
    case PORT_FILTERED:      return "filtered";
    case PORT_OPEN_FILTERED: return "open|filtered";
    case PORT_UNFILTERED:    return "unfiltered";
    default:                 return "?";
    }
}

const char *portscan_method_name(PsScanMethod method) {
    switch (method) {
    case PS_METHOD_CONNECT:  return "connect";
    case PS_METHOD_RAW_IP:   return "raw-ip";
    case PS_METHOD_RAW_L2:   return "raw-l2";
    case PS_METHOD_UDP:      return "udp-raw";
    case PS_METHOD_IP_PROTO: return "ip-proto";
    default:                 return "none";
    }
}

/* ---------- PortSpec yardımcıları ---------- */
void portscan_spec_range(PortSpec *spec, int start_port, int end_port) {
    if (!spec) return;
    memset(spec, 0, sizeof(*spec));
    spec->kind       = PS_SPEC_RANGE;
    spec->start_port = start_port;
    spec->end_port   = end_port;
}

void portscan_spec_top(PortSpec *spec, int top_count) {
    if (!spec) return;
    memset(spec, 0, sizeof(*spec));
    spec->kind      = PS_SPEC_TOP;
    spec->top_count = top_count;
}

void portscan_spec_list(PortSpec *spec, const int *ports, int count) {
    if (!spec) return;
    memset(spec, 0, sizeof(*spec));
    spec->kind = PS_SPEC_LIST;
    if (!ports || count <= 0) return;
    if (count > PS_MAX_PORTS) count = PS_MAX_PORTS;
    memcpy(spec->ports, ports, (size_t)count * sizeof(int));
    spec->count = count;
}

/* "80,443,1000-2000,5876" -> sıralı/tekrarsız port listesi */
int portscan_parse_ports(const char *text, PortSpec *out,
                         char *err, size_t err_sz) {
    if (!text || !out) {
        PS_ERR("Port listesi boş");
        return 0;
    }
    while (*text && isspace((unsigned char)*text)) text++;
    if (!*text) {
        PS_ERR("Port listesi boş");
        return 0;
    }

    unsigned char *seen = (unsigned char *)calloc(65536, 1);
    if (!seen) {
        PS_ERR("Bellek yetersiz");
        return 0;
    }

    const char *p = text;
    int count = 0;
    int ok = 1;

    while (*p && ok) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (!*p) break;

        char *end = NULL;
        errno = 0;
        long a = strtol(p, &end, 10);
        if (end == p || errno == ERANGE) {
            PS_ERR("Geçersiz değer: '%.24s'", p);
            ok = 0;
            break;
        }
        if (a < 1 || a > 65535) {
            PS_ERR("Port aralık dışı (1-65535): %ld", a);
            ok = 0;
            break;
        }
        p = end;
        while (*p == ' ' || *p == '\t') p++;

        long b = a;
        if (*p == '-') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
            errno = 0;
            b = strtol(p, &end, 10);
            if (end == p || errno == ERANGE) {
                PS_ERR("Geçersiz aralık bitişi: '%.24s'", p);
                ok = 0;
                break;
            }
            if (b < 1 || b > 65535) {
                PS_ERR("Port aralık dışı (1-65535): %ld", b);
                ok = 0;
                break;
            }
            if (b < a) {
                PS_ERR("Aralık ters: %ld-%ld", a, b);
                ok = 0;
                break;
            }
            p = end;
        }

        for (long q = a; q <= b; q++) {
            if (!seen[q]) {
                seen[q] = 1;
                count++;
                if (count > PS_MAX_PORTS) {
                    PS_ERR("En fazla %d port destekleniyor", PS_MAX_PORTS);
                    ok = 0;
                    break;
                }
            }
        }
        if (!ok) break;

        /* Virgül veya boşluk ayırıcı kabul edilir: "80 445 5984". */
        while (*p == ' ' || *p == '\t') p++;
        if (*p && *p != ',' && !isdigit((unsigned char)*p)) {
            PS_ERR("Beklenmeyen karakter: '%c'", *p);
            ok = 0;
            break;
        }
    }

    if (ok && count == 0) {
        PS_ERR("Port listesi boş");
        ok = 0;
    }

    if (ok) {
        memset(out, 0, sizeof(*out));
        out->kind = PS_SPEC_LIST;
        for (int q = 1; q <= 65535; q++)
            if (seen[q]) out->ports[out->count++] = q;
    }
    free(seen);
    return ok;
}

/* ---------- Hedef genişletme (IP / CIDR / aralık) ---------- */
static int _parse_ipv4_host(const char *s, uint32_t *out_host) {
    struct in_addr a;
    if (!s || inet_pton(AF_INET, s, &a) != 1) return 0;
    *out_host = ntohl(a.s_addr);
    return 1;
}

static int _add_target_ip(char out[][MAX_IP_LEN], int max, int *n, uint32_t host_ip) {
    struct in_addr a;
    a.s_addr = htonl(host_ip);
    char buf[MAX_IP_LEN];
    if (!inet_ntop(AF_INET, &a, buf, sizeof(buf))) return 0;
    for (int i = 0; i < *n; i++)
        if (strcmp(out[i], buf) == 0) return 1;   /* tekrarı yoksay */
    if (*n >= max) return 0;
    strncpy(out[*n], buf, MAX_IP_LEN - 1);
    out[*n][MAX_IP_LEN - 1] = '\0';
    (*n)++;
    return 1;
}

int portscan_expand_targets(const char *text, char out[][MAX_IP_LEN], int max,
                            char *err, size_t err_sz) {
    if (!text || !out || max <= 0) {
        PS_ERR("Hedef listesi boş");
        return -1;
    }
    int n = 0;
    const char *p = text;

    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (!*p) break;

        char tok[128];
        int ti = 0;
        while (*p && *p != ',' && !isspace((unsigned char)*p)) {
            if (ti < (int)sizeof(tok) - 1) tok[ti++] = *p;
            p++;
        }
        tok[ti] = '\0';
        if (!tok[0]) continue;

        char *slash = strchr(tok, '/');
        char *dash  = strchr(tok, '-');

        if (slash) {
            *slash = '\0';
            int prefix = atoi(slash + 1);
            if (prefix < 0 || prefix > 32) {
                PS_ERR("Geçersiz CIDR öneki: /%d", prefix);
                return -1;
            }
            uint32_t base;
            if (!_parse_ipv4_host(tok, &base)) {
                PS_ERR("Geçersiz IP: '%s'", tok);
                return -1;
            }
            uint32_t mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
            uint32_t start = base & mask;
            uint32_t end   = start | ~mask;
            uint64_t total = (uint64_t)end - start + 1u;
            if (total > (uint64_t)max || (uint64_t)n + total > (uint64_t)max) {
                PS_ERR("CIDR çok büyük (en fazla %d hedef)", max);
                return -1;
            }
            for (uint32_t ip = start; ; ip++) {
                if (!_add_target_ip(out, max, &n, ip)) {
                    PS_ERR("Hedef sınırı aşıldı (en fazla %d)", max);
                    return -1;
                }
                if (ip == end) break;
            }
        } else if (dash) {
            *dash = '\0';
            uint32_t a, b;
            if (!_parse_ipv4_host(tok, &a) || !_parse_ipv4_host(dash + 1, &b)) {
                PS_ERR("Geçersiz IP aralığı: '%s-%s'", tok, dash + 1);
                return -1;
            }
            if (b < a) {
                PS_ERR("IP aralığı ters");
                return -1;
            }
            uint64_t total = (uint64_t)b - a + 1u;
            if (total > (uint64_t)max || (uint64_t)n + total > (uint64_t)max) {
                PS_ERR("IP aralığı çok büyük (en fazla %d hedef)", max);
                return -1;
            }
            for (uint32_t ip = a; ; ip++) {
                if (!_add_target_ip(out, max, &n, ip)) {
                    PS_ERR("Hedef sınırı aşıldı (en fazla %d)", max);
                    return -1;
                }
                if (ip == b) break;
            }
        } else {
            uint32_t base;
            if (!_parse_ipv4_host(tok, &base)) {
                PS_ERR("Geçersiz IP: '%s'", tok);
                return -1;
            }
            if (!_add_target_ip(out, max, &n, base)) {
                PS_ERR("Hedef sınırı aşıldı (en fazla %d)", max);
                return -1;
            }
        }
    }

    if (n == 0) {
        PS_ERR("Hedef listesi boş");
        return -1;
    }
    return n;
}

/* ---------- Token bucket pacer ---------- */
static void _pacer_init(int max_rate, int min_rate) {
    memset(&g_pacer, 0, sizeof(g_pacer));
    platform_mutex_init(&g_pacer.lock);
    g_pacer.rate = (max_rate > 0) ? (double)max_rate : 0.0;
    /*
     * min_rate tek başına bir tavan değildir; nmap'te olduğu gibi alt sınır
     * davranışı _probe_delay() içinde gecikmeyi sınırlayarak uygulanır.
     * Burada burst, max_rate'in ~100 ms'lik dilimine eşitlenir.
     */
    g_pacer.burst = (g_pacer.rate > 0.0) ? (g_pacer.rate * 0.1) : 0.0;
    if (g_pacer.burst < 1.0) g_pacer.burst = 1.0;
    g_pacer.tokens      = g_pacer.burst;
    g_pacer.last_ms     = _get_time_ms();
    g_pacer.win_start_ms= g_pacer.last_ms;
    (void)min_rate;
}

static void _pacer_destroy(void) {
    platform_mutex_destroy(&g_pacer.lock);
}

/*
 * Saniyede gönderilecek paket sayısını max_rate ile sınırlayan gerçek
 * token-bucket. Tüm hedef ve worker'lar aynı buck'ı paylaşır. Kilit yalnız
 * token hesabı için kısa süre tutulur; bekleme kilit dışında yapılır.
 */
static void _pacer_take(PsWorker *w) {
    if (g_pacer.rate <= 0.0) return;
    for (;;) {
        if (_cancelled(w)) return;
        double wait_ms = 0.0;
        platform_mutex_lock(&g_pacer.lock);
        double now = _get_time_ms();
        double elapsed = now - g_pacer.last_ms;
        if (elapsed > 0.0) {
            g_pacer.tokens += elapsed * g_pacer.rate / 1000.0;
            if (g_pacer.tokens > g_pacer.burst) g_pacer.tokens = g_pacer.burst;
            g_pacer.last_ms = now;
        }
        if (g_pacer.tokens >= 1.0) {
            g_pacer.tokens -= 1.0;
            g_pacer.sent++;
            if (now - g_pacer.win_start_ms >= 1000.0) {
                g_pacer.measured_pps =
                    (double)g_pacer.sent * 1000.0 / (now - g_pacer.win_start_ms);
                g_pacer.sent = 0;
                g_pacer.win_start_ms = now;
            }
            platform_mutex_unlock(&g_pacer.lock);
            return;
        }
        wait_ms = (1.0 - g_pacer.tokens) * 1000.0 / g_pacer.rate;
        platform_mutex_unlock(&g_pacer.lock);

        if (wait_ms < 1.0) wait_ms = 1.0;
        if (wait_ms > 50.0) wait_ms = 50.0;
        platform_sleep_ms((unsigned int)wait_ms);
    }
}

/* ---------- Sonuç kaydı yönetimi ---------- */
static void _free_results_ports(PortScanResults *r) {
    if (!r) return;
    free(r->ports);
    r->ports = NULL;
    r->ports_count = 0;
    r->ports_capacity = 0;
}

static void _free_targets_locked(void) {
    PsTargetRecord *t = g_targets;
    while (t) {
        PsTargetRecord *next = t->next;
        _free_results_ports(&t->data);
        platform_mutex_destroy(&t->lock);
        platform_mutex_destroy(&t->rtt_lock);
        free(t);
        t = next;
    }
    g_targets = NULL;
    g_target_count = 0;
}

/* Çağıran, kayıt kilidini tutmalıdır. */
static int _ensure_capacity(PortScanResults *d, int need) {
    if (need <= d->ports_capacity) return 1;
    if (need > PS_MAX_RESULTS) return 0;
    int cap = d->ports_capacity > 0 ? d->ports_capacity : 32;
    while (cap < need) cap *= 2;
    if (cap > PS_MAX_RESULTS) cap = PS_MAX_RESULTS;
    if (cap < need) return 0;
    PortResult *np = (PortResult *)realloc(d->ports,
                                           (size_t)cap * sizeof(PortResult));
    if (!np) return 0;
    d->ports = np;
    d->ports_capacity = cap;
    return 1;
}

/* PortResult hazırlandıktan SONRA çağrılır; kilit yalnız veri içindir. */
static void _record_probe(PsWorker *w, int port, const PortResult *pr, int status) {
    PsTargetRecord *rec = w->rec;
    int interesting = (status == PORT_OPEN || status == PORT_OPEN_FILTERED ||
                       status == PORT_UNFILTERED);

    platform_mutex_lock(&rec->lock);
    PortScanResults *d = &rec->data;
    d->total_scanned++;

    switch (status) {
    case PORT_OPEN:          d->open_count++;          break;
    case PORT_CLOSED:        d->closed_count++;        break;
    case PORT_FILTERED:      d->filtered_count++;      break;
    case PORT_OPEN_FILTERED:d->open_filtered_count++;  break;
    case PORT_UNFILTERED:    d->unfiltered_count++;    break;
    default: break;
    }

    if (interesting) {
        if (_ensure_capacity(d, d->ports_count + 1)) {
            d->ports[d->ports_count] = *pr;
            d->ports[d->ports_count].port = port;
            d->ports[d->ports_count].status = (PortStatus)status;
            d->ports_count++;
        } else {
            d->results_overflow++;
        }
    }

    if (pr->ttl > 0 && d->os_guess[0] == '\0') {
        strncpy(d->os_guess, portscan_guess_os(pr->ttl), sizeof(d->os_guess) - 1);
        d->os_confidence = 60;
    }
    if (w->degraded)
        d->degraded_mask |= w->degraded;
    if (w->sd->stealth.spoof_mac_enabled && w->l2_ready)
        d->mac_spoof_used = 1;
    if (w->sd->stealth.fragment_ip) d->fragmented = 1;

    d->generation++;
    platform_mutex_unlock(&rec->lock);
}

/* ---------- Adaptif RTT (Jacobson/Karels) ---------- */
static void _note_rtt(PsTargetRecord *rec, double rtt_ms) {
    if (rtt_ms <= 0.0 || rtt_ms > 60000.0) return;
    platform_mutex_lock(&rec->rtt_lock);
    if (rec->rtt_samples == 0) {
        rec->srtt_ms   = rtt_ms;
        rec->rttvar_ms = rtt_ms / 2.0;
    } else {
        double diff = fabs(rec->srtt_ms - rtt_ms);
        rec->rttvar_ms = 0.75 * rec->rttvar_ms + 0.25 * diff;
        rec->srtt_ms   = 0.875 * rec->srtt_ms + 0.125 * rtt_ms;
    }
    if (rec->rtt_samples < 1000000) rec->rtt_samples++;
    platform_mutex_unlock(&rec->rtt_lock);
}

static int _timeout_ms(PsWorker *w) {
    int base = (int)(PS_TIMEOUT_BASE * w->tm.timeout_mult);
    if (base < 50) base = 50;

    if (!w->sd->stealth.adaptive_timeout) return base;

    platform_mutex_lock(&w->rec->rtt_lock);
    int samples = w->rec->rtt_samples;
    double srtt = w->rec->srtt_ms;
    double var  = w->rec->rttvar_ms;
    platform_mutex_unlock(&w->rec->rtt_lock);

    if (samples < 2) return base;
    double t = srtt + 4.0 * var + 10.0;
    if (t < (double)w->tm.min_timeout_ms) t = w->tm.min_timeout_ms;
    if (t > (double)base * 2.0) t = (double)base * 2.0;
    return (int)t;
}

/* ---------- Gecikme / iptal edilebilir bekleme ---------- */
static int _sleep_cancel(int ms, PsWorker *w) {
    while (ms > 0) {
        if (_cancelled(w)) return 0;
        int chunk = ms > 100 ? 100 : ms;
        platform_sleep_ms((unsigned int)chunk);
        ms -= chunk;
    }
    return 1;
}

/*
 * Template gecikmesi + jitter. min_rate verilmişse gecikme, worker sayısı
 * dikkate alınarak toplam hızın alt sınırın altına düşmeyeceği şekilde
 * sınırlandırılır: nthreads * 1000 / delay >= min_rate.
 */
static void _probe_delay(PsWorker *w) {
    int d = w->tm.min_delay_ms;
    if (w->tm.max_delay_ms > w->tm.min_delay_ms) {
        int span = w->tm.max_delay_ms - w->tm.min_delay_ms;
        d += _rng_range(&w->seed, 0, span);
    }
    if (w->tm.jitter_percent > 0 && d > 0) {
        int jmax = (int)((int64_t)d * w->tm.jitter_percent / 100);
        if (jmax > 0) d += _rng_range(&w->seed, 0, jmax);
    }
    if (w->tm.min_rate > 0 && w->nthreads > 0 && d > 0) {
        int cap = (int)((int64_t)w->nthreads * 1000 / w->tm.min_rate);
        if (cap < 0) cap = 0;
        if (d > cap) d = cap;
    }
    if (d > 0) _sleep_cancel(d, w);
}

/* ---------- Checksum ---------- */
static uint16_t _cksum(const void *buf, int len) {
    uint32_t s = 0;
    const uint16_t *p = (const uint16_t *)buf;
    while (len > 1) { s += *p++; len -= 2; }
    if (len) s += *(const uint8_t *)p;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

/* ---------- Paket inşası ---------- */
static int _build_tcp4(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                       uint8_t flags, uint32_t seq, uint8_t ttl, uint16_t ipid,
                       unsigned char *out, int out_sz) {
    if (out_sz < 40) return 0;
    memset(out, 0, 40);
    struct iphdr  *ip  = (struct iphdr *)out;
    struct tcphdr *tcp = (struct tcphdr *)(out + 20);

    ip->version  = 4;
    ip->ihl      = 5;
    ip->tot_len  = htons(40);
    ip->id       = htons(ipid);
    ip->ttl      = ttl;
    ip->protocol = IPPROTO_TCP;
    ip->saddr    = src;
    ip->daddr    = dst;

    tcp->source = htons(sport);
    tcp->dest   = htons(dport);
    tcp->seq    = htonl(seq);
    tcp->doff   = 5;
    tcp->window = htons(65535);
    if (flags & TF_SYN) tcp->syn = 1;
    if (flags & TF_FIN) tcp->fin = 1;
    if (flags & TF_RST) tcp->rst = 1;
    if (flags & TF_ACK) tcp->ack = 1;
    if (flags & TF_PSH) tcp->psh = 1;
    if (flags & TF_URG) tcp->urg = 1;

    struct {
        uint32_t s, d;
        uint8_t  z, p;
        uint16_t l;
    } __attribute__((packed)) ph;
    ph.s = src; ph.d = dst; ph.z = 0; ph.p = IPPROTO_TCP; ph.l = htons(20);

    unsigned char cb[32];
    memcpy(cb, &ph, 12);
    memcpy(cb + 12, tcp, 20);
    tcp->check = _cksum(cb, 32);
    return 40;
}

static int _build_udp4(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
                       const unsigned char *payload, int payload_len,
                       uint8_t ttl, unsigned char *out, int out_sz) {
    int udp_len = 8 + payload_len;
    int total   = 20 + udp_len;
    if (out_sz < total || udp_len > 65507) return 0;
    memset(out, 0, (size_t)total);

    struct iphdr  *ip  = (struct iphdr *)out;
    struct udphdr *udp = (struct udphdr *)(out + 20);

    ip->version  = 4;
    ip->ihl      = 5;
    ip->tot_len  = htons((uint16_t)total);
    {
        uint32_t rid_seed = (uint32_t)_get_time_ms() ^ (uint32_t)(uintptr_t)out;
        ip->id = htons((uint16_t)_rng_next(&rid_seed));
    }
    ip->ttl      = ttl;
    ip->protocol = IPPROTO_UDP;
    ip->saddr    = src;
    ip->daddr    = dst;

    udp->source = htons(sport);
    udp->dest   = htons(dport);
    udp->len    = htons((uint16_t)udp_len);
    if (payload_len > 0 && payload)
        memcpy(out + 28, payload, (size_t)payload_len);

    struct {
        uint32_t s, d;
        uint8_t  z, p;
        uint16_t l;
    } __attribute__((packed)) ph;
    ph.s = src; ph.d = dst; ph.z = 0; ph.p = IPPROTO_UDP;
    ph.l = htons((uint16_t)udp_len);

    unsigned char cb[12 + 8 + 64];
    if (udp_len > (int)sizeof(cb) - 12) return 0;
    memcpy(cb, &ph, 12);
    memcpy(cb + 12, udp, (size_t)udp_len);
    uint16_t c = _cksum(cb, 12 + udp_len);
    udp->check = (c == 0) ? 0xFFFF : c;
    return total;
}

static int _build_ip4(uint32_t src, uint32_t dst, uint8_t proto, const unsigned char *payload,
                      int payload_len, uint8_t ttl, unsigned char *out, int out_sz) {
    int total = 20 + payload_len;
    if (out_sz < total) return 0;
    memset(out, 0, (size_t)total);
    struct iphdr *ip = (struct iphdr *)out;
    ip->version  = 4;
    ip->ihl      = 5;
    ip->tot_len  = htons((uint16_t)total);
    {
        uint32_t rid_seed = (uint32_t)_get_time_ms() ^ (uint32_t)(uintptr_t)out;
        ip->id = htons((uint16_t)_rng_next(&rid_seed));
    }
    ip->ttl      = ttl;
    ip->protocol = proto;
    ip->saddr    = src;
    ip->daddr    = dst;
    if (payload_len > 0 && payload)
        memcpy(out + 20, payload, (size_t)payload_len);
    return total;
}

/* ---------- Yerel arayüz / MAC yardımcıları ---------- */
static uint32_t _local_ip(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct sockaddr_in d;
    memset(&d, 0, sizeof(d));
    d.sin_family = AF_INET;
    d.sin_port = htons(80);
    inet_pton(AF_INET, "8.8.8.8", &d.sin_addr);
    uint32_t ip = 0;
    if (connect(s, (struct sockaddr *)&d, sizeof(d)) == 0) {
        struct sockaddr_in l;
        socklen_t ln = sizeof(l);
        if (getsockname(s, (struct sockaddr *)&l, &ln) == 0)
            ip = l.sin_addr.s_addr;
    }
    close(s);
    return ip;
}

static int _mac_from_iface(const char *ifname, uint8_t mac[6]) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    int ok = 0;
    if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0) {
        memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
        ok = 1;
    }
    close(s);
    return ok;
}

static int _local_ip_iface(uint32_t *ip_out, char *ifname, size_t ifname_sz,
                           uint8_t mac[6]) {
    uint32_t want = _local_ip();
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return 0;

    int found = 0;
    const char *fallback = NULL;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
        if (want != 0 && sin->sin_addr.s_addr == want) {
            strncpy(ifname, p->ifa_name, ifname_sz - 1);
            ifname[ifname_sz - 1] = '\0';
            *ip_out = sin->sin_addr.s_addr;
            found = 1;
            break;
        }
        if (!fallback && sin->sin_addr.s_addr != htonl(INADDR_LOOPBACK) &&
            (p->ifa_flags & IFF_UP))
            fallback = p->ifa_name;
    }
    if (!found && fallback) {
        strncpy(ifname, fallback, ifname_sz - 1);
        ifname[ifname_sz - 1] = '\0';
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
            if (strcmp(p->ifa_name, ifname) == 0) {
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
                *ip_out = sin->sin_addr.s_addr;
                found = 1;
                break;
            }
        }
    }
    freeifaddrs(ifa);
    if (!found) return 0;
    if (!_mac_from_iface(ifname, mac)) return 0;
    return 1;
}

static int _parse_mac(const char *s, uint8_t mac[6]) {
    unsigned int v[6];
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x",
                     &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return 0;
    for (int i = 0; i < 6; i++) {
        if (v[i] > 255) return 0;
        mac[i] = (uint8_t)v[i];
    }
    return 1;
}

static int _mac_for_ip(const char *ip, uint8_t mac[6]) {
    FILE *f = fopen("/proc/net/arp", "r");
    if (!f) return 0;
    char line[256];
    int ok = 0;
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    while (fgets(line, sizeof(line), f)) {
        char sip[64], hw[64], mask[64], dev[64];
        unsigned int hwtype = 0, flags = 0;
        if (sscanf(line, "%63s %x %x %63s %63s %63s",
                   sip, &hwtype, &flags, hw, mask, dev) == 6) {
            if (strcmp(sip, ip) == 0 && _parse_mac(hw, mac)) { ok = 1; break; }
        }
    }
    fclose(f);
    return ok;
}

static int _default_gateway_ip(char *out, size_t out_sz) {
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return 0;
    char line[256];
    int ok = 0;
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }
    while (fgets(line, sizeof(line), f)) {
        char iface[32];
        unsigned long dest = 0, gw = 0, flags = 0;
        if (sscanf(line, "%31s %lx %lx %lx", iface, &dest, &gw, &flags) == 4) {
            if (dest == 0 && (flags & 0x2)) {
                struct in_addr a;
                a.s_addr = (uint32_t)gw;
                if (inet_ntop(AF_INET, &a, out, out_sz)) { ok = 1; break; }
            }
        }
    }
    fclose(f);
    return ok;
}

/* ---------- L2 (AF_PACKET) gönderim ---------- */
typedef struct {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t proto;
} __attribute__((packed)) PsEthHdr;

static int _l2_open(PsWorker *w) {
    uint8_t mac[6];
    char ifname[IFNAMSIZ] = {0};
    if (!_local_ip_iface(&w->src_ip, ifname, sizeof(ifname), mac)) return 0;
    memcpy(w->src_mac, mac, 6);

    if (!_mac_for_ip(w->rec->target_ip, w->dst_mac)) {
        char gw[MAX_IP_LEN];
        if (_default_gateway_ip(gw, sizeof(gw)) && _mac_for_ip(gw, w->dst_mac)) {
            /* hedef uzak ağda: gateway MAC'i kullan */
        } else {
            memset(w->dst_mac, 0xFF, 6);
            w->degraded |= PS_DEGRADE_MAC;
        }
    }

    w->spoof_mac[0] = (uint8_t)((_rng_next(&w->seed) & 0xFC) | 0x02);
    for (int i = 1; i < 6; i++)
        w->spoof_mac[i] = (uint8_t)_rng_next(&w->seed);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (fd < 0) return 0;

    memset(&w->l2_addr, 0, sizeof(w->l2_addr));
    w->l2_addr.sll_family   = AF_PACKET;
    w->l2_addr.sll_protocol = htons(ETH_P_IP);
    w->l2_addr.sll_ifindex  = (int)if_nametoindex(ifname);
    if (w->l2_addr.sll_ifindex == 0 ||
        bind(fd, (struct sockaddr *)&w->l2_addr, sizeof(w->l2_addr)) < 0) {
        close(fd);
        return 0;
    }
    w->l2 = fd;
    return 1;
}

static int _l2_send_one(PsWorker *w, const unsigned char *pkt, int len,
                        const uint8_t src_mac[6]) {
    unsigned char frame[14 + 1600];
    if (len <= 0 || len > 1600) return -1;

    ((struct iphdr *)pkt)->check = 0;
    ((struct iphdr *)pkt)->check = _cksum(pkt, 20);

    PsEthHdr *eth = (PsEthHdr *)frame;
    memcpy(eth->dst, w->dst_mac, 6);
    memcpy(eth->src, src_mac, 6);
    eth->proto = htons(ETH_P_IP);
    memcpy(frame + 14, pkt, (size_t)len);

    ssize_t n = sendto(w->l2, frame, (size_t)(14 + len), 0,
                       (struct sockaddr *)&w->l2_addr, sizeof(w->l2_addr));
    if (n < 0) return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    return 0;
}

static int _l2_send(PsWorker *w, unsigned char *pkt, int len, int frag) {
    if (!w->l2_ready || w->l2 < 0) return -1;
    const uint8_t *sm = w->sd->stealth.spoof_mac_enabled ? w->spoof_mac : w->src_mac;

    if (!frag || len <= 28)
        return _l2_send_one(w, pkt, len, sm);

    /* İki parça: ilk 8 bayt (offset 0, MF), kalan (offset 1) */
    unsigned char f1[28];
    memcpy(f1, pkt, 28);
    struct iphdr *i1 = (struct iphdr *)f1;
    i1->tot_len  = htons(28);
    i1->frag_off = htons(0x2000);
    i1->check    = 0;

    unsigned char f2[1600];
    int rest = len - 28;
    memcpy(f2, pkt, 20);
    memcpy(f2 + 20, pkt + 28, (size_t)rest);
    struct iphdr *i2 = (struct iphdr *)f2;
    i2->tot_len  = htons((uint16_t)(20 + rest));
    i2->frag_off = htons(1);
    i2->check    = 0;

    if (_l2_send_one(w, f1, 28, sm) < 0) return -1;
    platform_sleep_ms(1);
    return _l2_send_one(w, f2, 20 + rest, sm);
}

/* ---------- Raw IP gönderim (fragmentasyon dahil) ---------- */
static int _send_frags_raw(PsWorker *w, const unsigned char *pkt, int len) {
    struct iphdr *o = (struct iphdr *)pkt;
    uint32_t dst = o->daddr;

    unsigned char f1[28];
    memcpy(f1, pkt, 28);
    struct iphdr *i1 = (struct iphdr *)f1;
    i1->tot_len  = htons(28);
    i1->frag_off = htons(0x2000);
    i1->check    = 0;
    i1->check    = _cksum(f1, 20);

    unsigned char f2[1600];
    int rest = len - 28;
    memcpy(f2, pkt, 20);
    memcpy(f2 + 20, pkt + 28, (size_t)rest);
    struct iphdr *i2 = (struct iphdr *)f2;
    i2->tot_len  = htons((uint16_t)(20 + rest));
    i2->frag_off = htons(1);
    i2->check    = 0;
    i2->check    = _cksum(f2, 20);

    struct sockaddr_in da;
    memset(&da, 0, sizeof(da));
    da.sin_family = AF_INET;
    da.sin_addr.s_addr = dst;

    if (sendto(w->raw_send, f1, 28, 0, (struct sockaddr *)&da, sizeof(da)) < 0)
        return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    platform_sleep_ms(1);
    if (sendto(w->raw_send, f2, 20 + rest, 0,
               (struct sockaddr *)&da, sizeof(da)) < 0)
        return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    return 0;
}

/*
 * IP paketini seçilen yöntemle gönderir.
 * use_l2: AF_PACKET + (isteğe bağlı) sahte kaynak MAC
 * frag  : IP fragmentasyonu (2 parça)
 */
static int _send_packet(PsWorker *w, unsigned char *pkt, int len,
                        int frag, int use_l2) {
    if (use_l2 && w->l2_ready)
        return _l2_send(w, pkt, len, frag);

    if (w->raw_send < 0) return -1;

    if (frag && len > 28)
        return _send_frags_raw(w, pkt, len);

    struct iphdr *ip = (struct iphdr *)pkt;
    ip->check = 0;
    ip->check = _cksum(pkt, 20);

    struct sockaddr_in da;
    memset(&da, 0, sizeof(da));
    da.sin_family = AF_INET;
    da.sin_addr.s_addr = ip->daddr;

    if (sendto(w->raw_send, pkt, (size_t)len, 0,
               (struct sockaddr *)&da, sizeof(da)) < 0)
        return -1;
    atomic_fetch_add(&w->rec->packets_sent, 1);
    return 0;
}

/* TCP yanıtı: kind 1=SYN/ACK, 2=RST, 3=diğer */
static int _wait_tcp_reply(PsWorker *w, uint32_t target_ip, int tport, int sport,
                           double t0, int timeout_ms,
                           int *kind, int *rst_window, int *ttl, double *rtt) {
    double end = t0 + (double)timeout_ms;
    for (;;) {
        if (_cancelled(w)) return -1;
        double now = _get_time_ms();
        int rem = (int)(end - now);
        if (rem <= 0) return 0;
        if (rem > 100) rem = 100;

        struct pollfd pfd;
        pfd.fd = w->raw_tcp;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc == 0) continue;
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        unsigned char buf[1500];
        int n = (int)recv(w->raw_tcp, buf, sizeof(buf), 0);
        if (n <= 0) continue;
        if (n < 40) continue;

        struct iphdr *ip = (struct iphdr *)buf;
        int ihl = ip->ihl * 4;
        if (ihl < 20 || n < ihl + 20) continue;
        if (ip->saddr != target_ip) continue;

        struct tcphdr *tcp = (struct tcphdr *)(buf + ihl);
        if (ntohs(tcp->source) != (uint16_t)tport) continue;
        if (ntohs(tcp->dest)   != (uint16_t)sport) continue;

        *rtt        = _get_time_ms() - t0;
        *ttl        = ip->ttl;
        *rst_window = ntohs(tcp->window);
        if (tcp->syn && tcp->ack)      *kind = 1;
        else if (tcp->rst)             *kind = 2;
        else                           *kind = 3;
        return 1;
    }
}

/* ---------- Banner / ürün çıkarma ---------- */
/*
 * Banner tek satıra indirilir: CR/LF ve kontrol karakterleri boşluğa
 * çevrilir, ardışık boşluklar sadeleştirilir, sonda boşluk bırakılmaz.
 */
static void _sanitize_banner(char *s) {
    int w = 0;
    int last_space = 0;
    for (int i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32 || c == 127) c = ' ';
        if (c == ' ') {
            if (w == 0 || last_space) continue;
            last_space = 1;
        } else {
            last_space = 0;
        }
        s[w++] = (char)c;
    }
    while (w > 0 && s[w - 1] == ' ') w--;
    s[w] = '\0';
}

static void _extract_product(const char *banner, PortResult *pr) {
    const char *p;
    if ((p = strstr(banner, "SSH-")) != NULL) {
        snprintf(pr->product, sizeof(pr->product), "%.60s", p);
        const char *v = p + 4;
        const char *sep = strchr(v, ' ');
        if (sep && sep > v) {
            size_t n = (size_t)(sep - v);
            if (n >= sizeof(pr->version)) n = sizeof(pr->version) - 1;
            memcpy(pr->version, v, n);
            pr->version[n] = '\0';
        }
    } else if ((p = strstr(banner, "220 ")) != NULL) {
        snprintf(pr->product, sizeof(pr->product), "%.60s", p + 4);
    } else if ((p = strstr(banner, "Server:")) != NULL) {
        snprintf(pr->product, sizeof(pr->product), "%.60s", p + 7);
    } else if (banner[0]) {
        snprintf(pr->product, sizeof(pr->product), "%.60s", banner);
    }
}

static void _grab_banner(int s, PortResult *pr) {
    struct timeval rtv;
    rtv.tv_sec = 0;
    rtv.tv_usec = 400000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

    char buf[PS_MAX_BANNER];
    memset(buf, 0, sizeof(buf));
    char cbuf[256];
    memset(cbuf, 0, sizeof(cbuf));

    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len  = sizeof(buf) - 1;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    int n = (int)recvmsg(s, &msg, 0);
    if (n > 0) {
        buf[n] = '\0';
        _sanitize_banner(buf);
        strncpy(pr->banner, buf, sizeof(pr->banner) - 1);
        _extract_product(pr->banner, pr);
        if (pr->port == 443 || pr->port == 8443 || pr->port == 993 ||
            pr->port == 995 || pr->port == 465 || pr->port == 636)
            pr->is_ssl = 1;
        else if (strstr(pr->banner, "SSL") || strstr(pr->banner, "TLS"))
            pr->is_ssl = 1;
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TTL &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int ttl = 0;
            memcpy(&ttl, CMSG_DATA(cm), sizeof(int));
            if (ttl > 0) pr->ttl = ttl;
        }
    }
}

static int _poll_writable(int fd, int timeout_ms, PsWorker *w) {
    double end = _get_time_ms() + (double)timeout_ms;
    for (;;) {
        if (_cancelled(w)) return -1;
        double now = _get_time_ms();
        int rem = (int)(end - now);
        if (rem <= 0) return 0;
        if (rem > 100) rem = 100;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc > 0) return 1;
        if (rc < 0 && errno != EINTR) return -1;
    }
}

/* ---------- TCP connect probe ---------- */
static int _probe_connect(PsWorker *w, int port, PortResult *pr) {
    int retries = w->tm.max_retransmits;
    pr->actual_method = PS_METHOD_CONNECT;

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return PORT_FILTERED;

        int fl = fcntl(s, F_GETFL, 0);
        if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);
        int on = 1;
        setsockopt(s, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family      = AF_INET;
        addr.sin_port        = htons((uint16_t)port);
        addr.sin_addr.s_addr = w->rec->ip_addr;

        double t0 = _get_time_ms();
        int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
        if (rc != 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
            int e = errno;
            close(s);
            if (e == ECONNREFUSED) return PORT_CLOSED;
            if (e == EHOSTUNREACH || e == ENETUNREACH) return PORT_FILTERED;
            continue;
        }

        int prc = _poll_writable(s, _timeout_ms(w), w);
        if (prc < 0) { close(s); return -1; }
        if (prc == 0) { close(s); pr->retransmits = attempt; continue; }

        int err = 0;
        socklen_t el = sizeof(err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
        if (err) {
            close(s);
            pr->retransmits = attempt;
            if (err == ECONNREFUSED) return PORT_CLOSED;
            if (err == EHOSTUNREACH || err == ENETUNREACH) return PORT_FILTERED;
            continue;
        }

        pr->rtt_ms = _get_time_ms() - t0;
        pr->actual_method = PS_METHOD_CONNECT;
        pr->retransmits = attempt;
        _note_rtt(w->rec, pr->rtt_ms);

        if (fl >= 0) fcntl(s, F_SETFL, fl);
        _grab_banner(s, pr);
        close(s);
        return PORT_OPEN;
    }
    return PORT_FILTERED;
}

/* ---------- Decoy kaynak IP üretimi ---------- */
static int _random_decoy_ip(uint32_t *seed, uint32_t *out) {
    for (int i = 0; i < 24; i++) {
        uint32_t h = _rng_next(seed);
        uint8_t a = (uint8_t)(h >> 24);
        uint8_t b = (uint8_t)(h >> 16);
        if (a == 0 || a == 10 || a == 127 || a >= 224) continue;
        if (a == 172 && b >= 16 && b <= 31) continue;
        if (a == 192 && b == 168) continue;
        if (a == 169 && b == 254) continue;
        if (a == 100 && b >= 64 && b <= 127) continue;   /* CGNAT */
        *out = htonl(((uint32_t)a << 24) | ((uint32_t)b << 16) | (h & 0xFFFFu));
        return 1;
    }
    return 0;
}

/* ---------- Raw TCP probe (SYN/FIN/NULL/XMAS/Maimon/ACK/Window) ---------- */
/*
 * ACK ve Window aynı paketi (ACK) gönderir ama yorumlama yolları KASITLI
 * olarak ayrıdır:
 *   - ACK: RST -> unfiltered, yanıt yok -> filtered. Asla open/closed demez.
 *   - Window: RST'teki pencere alanı > 0 -> open, aksi halde closed.
 *     Modern stack'ler RST üzerinde pencereyi çoğunlukla 0 gönderdiği için
 *     bu çıkarım güvenilir değildir (nmap belgeleri de bunu belirtir).
 */
static int _probe_tcp_mode(PsWorker *w, int port, PsTcpMode mode, PortResult *pr) {
    int flags = 0;
    switch (mode) {
    case PS_TCP_SYN:    flags = TF_SYN; break;
    case PS_TCP_FIN:    flags = TF_FIN; break;
    case PS_TCP_NULL:   flags = 0; break;
    case PS_TCP_XMAS:   flags = TF_FIN | TF_PSH | TF_URG; break;
    case PS_TCP_MAIMON: flags = TF_FIN | TF_ACK; break;
    case PS_TCP_ACK:
    case PS_TCP_WINDOW: flags = TF_ACK; break;
    }

    /* Raw TCP dinleme yoksa (root yok): connect taramasına AÇIKÇA düş. */
    if (w->raw_tcp < 0) {
        w->degraded |= PS_DEGRADE_CONNECT;
        if (w->sd->stealth.spoof_mac_enabled) w->degraded |= PS_DEGRADE_MAC;
        pr->actual_method = PS_METHOD_CONNECT;
        return _probe_connect(w, port, pr);
    }

    int retries = w->tm.max_retransmits;
    int frag = w->sd->stealth.fragment_ip ? 1 : 0;
    int use_l2 = (w->sd->stealth.spoof_mac_enabled && w->l2_ready &&
                  w->raw_tcp >= 0);
    if (w->sd->stealth.spoof_mac_enabled && !w->l2_ready)
        w->degraded |= PS_DEGRADE_MAC;

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        uint16_t sport  = (uint16_t)_rng_range(&w->seed, 1024, 65535);
        uint16_t ipid   = (uint16_t)_rng_next(&w->seed);
        uint32_t seq    = _rng_next(&w->seed);
        int ttl = _rng_range(&w->seed, w->sd->stealth.ttl_min,
                             w->sd->stealth.ttl_max);

        int ndeco = w->sd->stealth.decoy_count;
        ndeco = _clamp_int(ndeco, 0, PS_MAX_DECOYS);
        PsJob jobs[PS_MAX_DECOYS + 1];
        int nj = 0;
        jobs[nj].src = w->src_ip;
        jobs[nj].sport = sport;
        jobs[nj].real = 1;
        nj++;

        for (int i = 0; i < ndeco; i++) {
            uint32_t dip = 0;
            if (w->sd->stealth.decoy_ips[i][0]) {
                dip = inet_addr(w->sd->stealth.decoy_ips[i]);
                if (dip == INADDR_NONE) continue;
            } else if (!_random_decoy_ip(&w->seed, &dip)) {
                w->degraded |= PS_DEGRADE_DECOY;
                continue;
            }
            if (dip == w->rec->ip_addr) continue;
            jobs[nj].src = dip;
            jobs[nj].sport = (uint16_t)_rng_range(&w->seed, 1024, 65535);
            jobs[nj].real = 0;
            nj++;
        }

        for (int i = nj - 1; i > 0; i--) {
            int j = (int)(_rng_next(&w->seed) % (uint32_t)(i + 1));
            PsJob t = jobs[i]; jobs[i] = jobs[j]; jobs[j] = t;
        }

        double t0 = 0.0;
        uint16_t real_sport = 0;
        int real_sent = 0;

        for (int i = 0; i < nj; i++) {
            unsigned char pkt[64];
            int len = _build_tcp4(jobs[i].src, w->rec->ip_addr, jobs[i].sport,
                                  (uint16_t)port, (uint8_t)flags,
                                  seq ^ (uint32_t)i, (uint8_t)ttl,
                                  (uint16_t)(ipid + i), pkt, sizeof(pkt));
            if (len <= 0) continue;
            int snd = _send_packet(w, pkt, len, frag, use_l2);
            if (snd < 0 && use_l2) {
                /* L2 başarısız: aynı probe'u IP katmanından tekrar dene */
                w->degraded |= PS_DEGRADE_MAC;
                use_l2 = 0;
                snd = _send_packet(w, pkt, len, frag, 0);
            }
            if (snd < 0) continue;
            if (jobs[i].real) {
                t0 = _get_time_ms();
                real_sport = jobs[i].sport;
                real_sent = 1;
            } else {
                atomic_fetch_add(&w->rec->decoys_sent, 1);
            }
        }

        if (!real_sent) {
            if (use_l2) {
                /* L2 gönderim başarısız: IP katmanına düş, MAC spoof raporla */
                w->degraded |= PS_DEGRADE_MAC;
                use_l2 = 0;
                continue;
            }
            /* Raw socket yok: connect scan'e düş ve bunu açıkça raporla */
            w->degraded |= PS_DEGRADE_CONNECT;
            int st = _probe_connect(w, port, pr);
            pr->actual_method = PS_METHOD_CONNECT;
            return st;
        }

        int kind = 0, win = 0, rttl = 0;
        double rtt = 0.0;
        int wr = _wait_tcp_reply(w, w->rec->ip_addr, port, real_sport,
                                 t0, _timeout_ms(w), &kind, &win, &rttl, &rtt);
        if (wr < 0) return -1;
        if (wr == 0) { pr->retransmits = attempt; continue; }

        pr->rtt_ms = rtt;
        pr->ttl = rttl;
        pr->retransmits = attempt;
        pr->actual_method = use_l2 ? PS_METHOD_RAW_L2 : PS_METHOD_RAW_IP;
        _note_rtt(w->rec, rtt);

        if (mode == PS_TCP_ACK) {
            /* ACK scan yalnız firewall durumunu söyler. */
            if (kind == 2) return PORT_UNFILTERED;
            return PORT_FILTERED;
        }
        if (mode == PS_TCP_WINDOW) {
            /*
             * RST penceresi > 0 ise açık kabul edilir; modern stack'lerde
             * RST window çoğunlukla 0 olduğundan sonuç güvenilmez olabilir.
             */
            if (kind == 2) return (win > 0) ? PORT_OPEN : PORT_CLOSED;
            return PORT_FILTERED;
        }
        if (mode == PS_TCP_SYN) {
            if (kind == 1) return PORT_OPEN;
            if (kind == 2) return PORT_CLOSED;
            return PORT_FILTERED;
        }
        /* FIN / NULL / XMAS / Maimon */
        if (kind == 2) return PORT_CLOSED;
        if (kind == 1) return PORT_OPEN;      /* bozuk stack: SYN/ACK */
        return PORT_OPEN_FILTERED;
    }

    pr->retransmits = retries;
    if (mode == PS_TCP_SYN || mode == PS_TCP_ACK || mode == PS_TCP_WINDOW)
        return PORT_FILTERED;
    return PORT_OPEN_FILTERED;
}

/* ---------- ICMP dinleme (UDP ve IP proto için ortak) ---------- */
/*
 * Gelen ICMP paketini, gönderdiğimiz orijinal paketin gömülü başlığıyla
 * eşleştirir. type/code döner; 1 = eşleşti.
 */
static int _icmp_match(PsWorker *w, const unsigned char *buf, int n,
                       int proto, int dport, int sport, uint32_t echo_id,
                       int *out_type, int *out_code) {
    if (n < 28) return 0;
    const struct iphdr *oip = (const struct iphdr *)buf;
    int ihl = oip->ihl * 4;
    if (ihl < 20 || n < ihl + 8) return 0;

    const struct icmphdr *ic = (const struct icmphdr *)(buf + ihl);
    int type = ic->type;
    int code = ic->code;

    if (proto == IPPROTO_ICMP && type == ICMP_ECHOREPLY) {
        if (ntohs(ic->un.echo.id) == (uint16_t)echo_id) {
            *out_type = type;
            *out_code = code;
            return 1;
        }
        return 0;
    }

    if (type != ICMP_DEST_UNREACH) return 0;

    int off = ihl + 8;
    if (n < off + 20) return 0;
    const struct iphdr *in = (const struct iphdr *)(buf + off);
    int ihl2 = in->ihl * 4;
    if (ihl2 < 20 || n < off + ihl2) return 0;

    if (in->daddr != w->rec->ip_addr) return 0;   /* hedefe giden paketimiz */
    if (in->saddr != w->src_ip) return 0;         /* bizim kaynak IP'miz */
    if (proto > 0 && in->protocol != (uint8_t)proto) return 0;

    if (proto == IPPROTO_UDP && dport > 0 && sport > 0) {
        if (n < off + ihl2 + 8) return 0;
        const struct udphdr *u = (const struct udphdr *)(buf + off + ihl2);
        if (ntohs(u->source) != (uint16_t)sport) return 0;
        if (ntohs(u->dest)   != (uint16_t)dport) return 0;
    }

    *out_type = type;
    *out_code = code;
    return 1;
}

/* 1 = eşleşen ICMP, 0 = timeout, -1 = iptal */
static int _icmp_wait(PsWorker *w, double end_ms, int proto, int dport, int sport,
                      uint32_t echo_id, int *type, int *code) {
    for (;;) {
        if (_cancelled(w)) return -1;
        double now = _get_time_ms();
        int rem = (int)(end_ms - now);
        if (rem <= 0) return 0;
        if (rem > 100) rem = 100;

        struct pollfd pfd;
        pfd.fd = w->icmp;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc == 0) continue;
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        unsigned char buf[1500];
        int n = (int)recv(w->icmp, buf, sizeof(buf), 0);
        if (n <= 0) continue;
        if (_icmp_match(w, buf, n, proto, dport, sport, echo_id, type, code))
            return 1;
    }
}

/* ---------- UDP scan ---------- */
/*
 * UDP'de yanıtsızlık "kapalı" DEĞİLDİR. Doğru semantik:
 *   - gerçek UDP yanıtı          -> open
 *   - ICMP type 3 code 3 (port)  -> closed
 *   - diğer ICMP unreachable     -> filtered
 *   - timeout                    -> open|filtered
 */
static int _probe_udp(PsWorker *w, int port, PortResult *pr) {
    int retries = w->tm.max_retransmits;
    int frag = w->sd->stealth.fragment_ip ? 1 : 0;
    int use_l2 = (w->sd->stealth.spoof_mac_enabled && w->l2_ready);
    int can_raw = (w->raw_send >= 0);
    int can_icmp = (w->icmp >= 0);

    pr->actual_method = PS_METHOD_UDP;
    if (!can_raw || !can_icmp) w->degraded |= PS_DEGRADE_RAW;
    if (w->sd->stealth.spoof_mac_enabled && !w->l2_ready)
        w->degraded |= PS_DEGRADE_MAC;

    unsigned char payload[8];
    memset(payload, 0, sizeof(payload));

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (us == INVALID_SOCKET) return PORT_FILTERED;

        struct sockaddr_in ba;
        memset(&ba, 0, sizeof(ba));
        ba.sin_family      = AF_INET;
        ba.sin_addr.s_addr = htonl(INADDR_ANY);
        ba.sin_port        = 0;
        if (bind(us, (struct sockaddr *)&ba, sizeof(ba)) < 0) {
            close(us);
            return PORT_FILTERED;
        }
        struct sockaddr_in la;
        socklen_t ll = sizeof(la);
        if (getsockname(us, (struct sockaddr *)&la, &ll) < 0) {
            close(us);
            return PORT_FILTERED;
        }
        uint16_t sport = ntohs(la.sin_port);

        struct sockaddr_in da;
        memset(&da, 0, sizeof(da));
        da.sin_family      = AF_INET;
        da.sin_port        = htons((uint16_t)port);
        da.sin_addr.s_addr = w->rec->ip_addr;

        int ttl = _rng_range(&w->seed, w->sd->stealth.ttl_min,
                             w->sd->stealth.ttl_max);
        int sent = 0;
        if (can_raw) {
            unsigned char pkt[64];
            int len = _build_udp4(w->src_ip, w->rec->ip_addr, sport,
                                  (uint16_t)port, payload, (int)sizeof(payload),
                                  (uint8_t)ttl, pkt, sizeof(pkt));
            if (len > 0) {
                int snd = _send_packet(w, pkt, len, frag, use_l2);
                if (snd < 0 && use_l2) {
                    w->degraded |= PS_DEGRADE_MAC;
                    use_l2 = 0;
                    snd = _send_packet(w, pkt, len, frag, 0);
                }
                if (snd == 0) sent = 1;
            }
        }
        if (!sent) {
            if (use_l2 && can_raw) {
                w->degraded |= PS_DEGRADE_MAC;
                use_l2 = 0;
            }
            if (sendto(us, payload, sizeof(payload), 0,
                       (struct sockaddr *)&da, sizeof(da)) < 0) {
                close(us);
                continue;
            }
            atomic_fetch_add(&w->rec->packets_sent, 1);
            if (!can_raw || !can_icmp) w->degraded |= PS_DEGRADE_RAW;
        }

        double t0 = _get_time_ms();
        double end = t0 + (double)_timeout_ms(w);
        int result = -2;

        while (result == -2) {
            if (_cancelled(w)) { close(us); return -1; }
            double now = _get_time_ms();
            int rem = (int)(end - now);
            if (rem <= 0) break;
            if (rem > 100) rem = 100;

            struct pollfd pfds[2];
            int nf = 0;
            pfds[nf].fd = us; pfds[nf].events = POLLIN; pfds[nf].revents = 0; nf++;
            if (can_icmp) {
                pfds[nf].fd = w->icmp;
                pfds[nf].events = POLLIN;
                pfds[nf].revents = 0;
                nf++;
            }
            int rc = poll(pfds, (nfds_t)nf, rem);
            if (rc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (rc == 0) continue;

            if (pfds[0].revents & POLLIN) {
                unsigned char rbuf[512];
                struct sockaddr_in fr;
                socklen_t fl = sizeof(fr);
                int n = (int)recvfrom(us, rbuf, sizeof(rbuf), 0,
                                      (struct sockaddr *)&fr, &fl);
                if (n >= 0 && fr.sin_addr.s_addr == w->rec->ip_addr &&
                    ntohs(fr.sin_port) == (uint16_t)port) {
                    pr->rtt_ms = _get_time_ms() - t0;
                    pr->actual_method = PS_METHOD_UDP;
                    _note_rtt(w->rec, pr->rtt_ms);
                    result = PORT_OPEN;
                    break;
                }
            }
            if (can_icmp && (pfds[nf - 1].revents & POLLIN)) {
                unsigned char ibuf[1500];
                int n = (int)recv(w->icmp, ibuf, sizeof(ibuf), 0);
                int type = 0, code = 0;
                if (n > 0 && _icmp_match(w, ibuf, n, IPPROTO_UDP, port, sport,
                                         0, &type, &code)) {
                    pr->rtt_ms = _get_time_ms() - t0;
                    _note_rtt(w->rec, pr->rtt_ms);
                    if (type == ICMP_DEST_UNREACH && code == ICMP_PORT_UNREACH)
                        result = PORT_CLOSED;
                    else
                        result = PORT_FILTERED;
                    break;
                }
            }
        }

        close(us);
        pr->retransmits = attempt;
        if (result == PORT_OPEN || result == PORT_CLOSED || result == PORT_FILTERED)
            return result;
    }
    return PORT_OPEN_FILTERED;
}

/* ---------- IP protocol scan (nmap -sO) ---------- */
static int _probe_ip_proto(PsWorker *w, int proto, PortResult *pr) {
    int retries = w->tm.max_retransmits;
    int frag = w->sd->stealth.fragment_ip ? 1 : 0;
    int use_l2 = (w->sd->stealth.spoof_mac_enabled && w->l2_ready);

    pr->actual_method = PS_METHOD_IP_PROTO;
    if (w->raw_send < 0 || w->icmp < 0) {
        w->degraded |= PS_DEGRADE_RAW;
        return PORT_FILTERED;
    }
    if (w->sd->stealth.spoof_mac_enabled && !w->l2_ready)
        w->degraded |= PS_DEGRADE_MAC;

    for (int attempt = 0; attempt <= retries; attempt++) {
        if (_cancelled(w)) return -1;
        _pacer_take(w);
        _probe_delay(w);

        unsigned char icmp_payload[8];
        int payload_len = 0;
        uint32_t echo_id = _rng_next(&w->seed) & 0xFFFF;
        if (proto == IPPROTO_ICMP) {
            memset(icmp_payload, 0, sizeof(icmp_payload));
            struct icmphdr *ih = (struct icmphdr *)icmp_payload;
            ih->type = ICMP_ECHO;
            ih->code = 0;
            ih->un.echo.id = htons((uint16_t)echo_id);
            ih->un.echo.sequence = htons(1);
            ih->checksum = _cksum(icmp_payload, 8);
            payload_len = 8;
        }

        int ttl = _rng_range(&w->seed, w->sd->stealth.ttl_min,
                             w->sd->stealth.ttl_max);
        unsigned char pkt[64];
        int len = _build_ip4(w->src_ip, w->rec->ip_addr, (uint8_t)proto,
                             icmp_payload, payload_len, (uint8_t)ttl,
                             pkt, sizeof(pkt));
        if (len <= 0) continue;
        int snd = _send_packet(w, pkt, len, (frag && payload_len > 8), use_l2);
        if (snd < 0 && use_l2) {
            w->degraded |= PS_DEGRADE_MAC;
            use_l2 = 0;
            snd = _send_packet(w, pkt, len, (frag && payload_len > 8), 0);
        }
        if (snd < 0) {
            w->degraded |= PS_DEGRADE_RAW;
            return PORT_FILTERED;
        }

        double t0 = _get_time_ms();
        int type = 0, code = 0;
        int wr = _icmp_wait(w, t0 + (double)_timeout_ms(w), proto, -1, -1,
                            echo_id, &type, &code);
        if (wr < 0) return -1;
        if (wr == 0) { pr->retransmits = attempt; continue; }

        pr->rtt_ms = _get_time_ms() - t0;
        pr->retransmits = attempt;
        _note_rtt(w->rec, pr->rtt_ms);

        if (type == ICMP_DEST_UNREACH && code == ICMP_PROT_UNREACH)
            return PORT_CLOSED;
        if (proto == IPPROTO_ICMP && type == ICMP_ECHOREPLY)
            return PORT_OPEN;
        return PORT_FILTERED;
    }
    return PORT_OPEN_FILTERED;
}

/* ---------- Probe dağıtıcısı ---------- */
static int _probe_port(PsWorker *w, int port, PortResult *pr) {
    switch (w->sd->type) {
    case PS_SCAN_CONNECT:
        return _probe_connect(w, port, pr);
    case PS_SCAN_SYN:
        return _probe_tcp_mode(w, port, PS_TCP_SYN, pr);
    case PS_SCAN_FIN:
        return _probe_tcp_mode(w, port, PS_TCP_FIN, pr);
    case PS_SCAN_NULL:
        return _probe_tcp_mode(w, port, PS_TCP_NULL, pr);
    case PS_SCAN_XMAS:
        return _probe_tcp_mode(w, port, PS_TCP_XMAS, pr);
    case PS_SCAN_MAIMON:
        return _probe_tcp_mode(w, port, PS_TCP_MAIMON, pr);
    case PS_SCAN_ACK:
        return _probe_tcp_mode(w, port, PS_TCP_ACK, pr);
    case PS_SCAN_WINDOW:
        return _probe_tcp_mode(w, port, PS_TCP_WINDOW, pr);
    case PS_SCAN_UDP:
        return _probe_udp(w, port, pr);
    case PS_SCAN_IP_PROTO:
        return _probe_ip_proto(w, port, pr);
    default:
        return -1;
    }
}

/* ---------- Worker soketleri ---------- */
static void _worker_close(PsWorker *w) {
    if (w->raw_send >= 0) close(w->raw_send);
    if (w->raw_tcp  >= 0) close(w->raw_tcp);
    if (w->icmp     >= 0) close(w->icmp);
    if (w->l2       >= 0) close(w->l2);
    w->raw_send = w->raw_tcp = w->icmp = w->l2 = -1;
    w->l2_ready = 0;
}

static void _worker_open(PsWorker *w) {
    w->raw_send = w->raw_tcp = w->icmp = w->l2 = -1;
    w->l2_ready = 0;
    w->degraded = 0;
    w->src_ip = _local_ip();

    PortScanType t = w->sd->type;

    if (t == PS_SCAN_CONNECT) {
        /* Connect scan kernel TCP kullanır; MAC spoof/L2 uygulanamaz. */
        if (w->sd->stealth.spoof_mac_enabled)
            w->degraded |= PS_DEGRADE_MAC;
        return;
    }

    w->raw_send = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (w->raw_send >= 0) {
        int on = 1;
        setsockopt(w->raw_send, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on));
    }

    if (t == PS_SCAN_UDP || t == PS_SCAN_IP_PROTO) {
        w->icmp = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (w->raw_send < 0 || w->icmp < 0)
            w->degraded |= PS_DEGRADE_RAW;
    } else {
        w->raw_tcp = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
        if (w->raw_send < 0 || w->raw_tcp < 0)
            w->degraded |= PS_DEGRADE_CONNECT;   /* connect'e düşülecek */
    }

    if (w->sd->stealth.spoof_mac_enabled) {
        if (!_l2_open(w)) {
            w->degraded |= PS_DEGRADE_MAC;
            if (w->l2 >= 0) { close(w->l2); w->l2 = -1; }
            w->l2_ready = 0;
        } else {
            w->l2_ready = 1;
        }
    }
}

/* ---------- Worker thread ---------- */
static void *_worker(void *arg) {
    PsWorker *w = (PsWorker *)arg;

    for (int i = 0; i < w->count; i++) {
        if (_cancelled(w)) break;
        int port = w->ports[w->start + i];

        PortResult pr;
        memset(&pr, 0, sizeof(pr));
        pr.port = port;
        strncpy(pr.service, portscan_service_name(port),
                sizeof(pr.service) - 1);

        int st = _probe_port(w, port, &pr);
        if (st < 0) break;   /* iptal */

        if (st == PORT_OPEN)
            pr.vuln_count = portscan_lookup_vulns(pr.service, pr.version,
                                                  pr.vulns, 8);

        _record_probe(w, port, &pr, st);
    }
    return NULL;
}

/* ---------- Hedef kaydı yardımcıları ---------- */
static int _session_cancelled(PsTargetRecord *r) {
    return atomic_load(&g_session_cancel) || atomic_load(&r->cancel);
}

static void _mark_cancelled(PsTargetRecord *r) {
    platform_mutex_lock(&r->lock);
    r->data.is_scanning = 0;
    r->data.scan_complete = 1;
    r->data.cancelled = 1;
    r->data.generation++;
    platform_mutex_unlock(&r->lock);
}

static void _reset_record(PsTargetRecord *r, const SessionData *sd) {
    platform_mutex_lock(&r->lock);
    _free_results_ports(&r->data);
    memset(&r->data, 0, sizeof(r->data));
    strncpy(r->data.target_ip, r->target_ip, MAX_IP_LEN - 1);
    r->data.scan_type         = sd->type;
    r->data.stealth           = sd->stealth;
    r->data.total_target_ports= sd->port_count;
    r->data.generation        = 1;
    platform_mutex_unlock(&r->lock);

    platform_mutex_lock(&r->rtt_lock);
    r->srtt_ms = 0.0;
    r->rttvar_ms = 0.0;
    r->rtt_samples = 0;
    platform_mutex_unlock(&r->rtt_lock);

    atomic_store(&r->cancel, 0);
    atomic_store(&r->packets_sent, 0);
    atomic_store(&r->decoys_sent, 0);
}

/* ---------- Bir hedefin tüm portlarını tara ---------- */
/* ---------- Sürüm tespiti aşaması ---------- */
typedef struct {
    PsTargetRecord *rec;
    int            *slots;      /* ports[] içindeki indeksler */
    int             n;
    _Atomic int     next;
    int             timeout_ms;
} PsVersionCtx;

static void *_version_worker(void *arg) {
    PsVersionCtx *c = (PsVersionCtx *)arg;
    char ip[MAX_IP_LEN];
    strncpy(ip, c->rec->target_ip, MAX_IP_LEN - 1);
    ip[MAX_IP_LEN - 1] = '\0';

    for (;;) {
        if (atomic_load(&c->rec->cancel) || atomic_load(&g_session_cancel)) break;
        int i = atomic_fetch_add(&c->next, 1);
        if (i >= c->n) break;
        int idx = c->slots[i];

        int port = 0;
        char svc[32] = {0};
        platform_mutex_lock(&c->rec->lock);
        if (idx < c->rec->data.ports_count) {
            port = c->rec->data.ports[idx].port;
            strncpy(svc, c->rec->data.ports[idx].service, sizeof(svc) - 1);
        }
        platform_mutex_unlock(&c->rec->lock);
        if (port <= 0) continue;
        if (strcmp(svc, "unknown") == 0) svc[0] = '\0';

        ServiceProbeResult sp;
        int got = service_probe_tcp(ip, port, svc, c->timeout_ms, &sp);
        if (!got || !sp.service[0]) continue;

        platform_mutex_lock(&c->rec->lock);
        PortScanResults *d = &c->rec->data;
        if (idx < d->ports_count && d->ports[idx].port == port) {
            PortResult *p = &d->ports[idx];
            if (sp.service[0]) snprintf(p->service, sizeof(p->service), "%s", sp.service);
            if (sp.product[0]) snprintf(p->product, sizeof(p->product), "%s", sp.product);
            if (sp.version[0]) snprintf(p->version, sizeof(p->version), "%s", sp.version);
            if (sp.info[0])    snprintf(p->info, sizeof(p->info), "%s", sp.info);
            if (sp.banner[0])  snprintf(p->banner, sizeof(p->banner), "%s", sp.banner);
            if (sp.os_hint[0]) snprintf(p->os_hint, sizeof(p->os_hint), "%s", sp.os_hint);
            p->is_ssl = sp.is_ssl ? 1 : 0;
            if (sp.is_auth_required) p->is_auth_required = 1;
            p->version_confidence = sp.confidence;
            p->vuln_count = portscan_lookup_vulns(p->service, p->version,
                                                  p->vulns, 8);
            if (sp.version[0]) d->version_detected++;
            d->generation++;
        }
        platform_mutex_unlock(&c->rec->lock);
    }
    return NULL;
}

/* Açık portlarda servis/sürüm tespiti; tarama bittikten sonra çalışır. */
static void _run_version_phase(PsTargetRecord *r, int timeout_ms, int nthreads) {
    int *slots = NULL;
    int n = 0;

    platform_mutex_lock(&r->lock);
    PortScanResults *d = &r->data;
    d->versioning = 1;
    d->version_detected = 0;
    d->generation++;
    for (int i = 0; i < d->ports_count; i++)
        if (d->ports[i].status == PORT_OPEN) n++;
    if (n > 0) {
        slots = (int *)malloc((size_t)n * sizeof(int));
        if (slots) {
            int k = 0;
            for (int i = 0; i < d->ports_count; i++)
                if (d->ports[i].status == PORT_OPEN) slots[k++] = i;
        } else {
            n = 0;
        }
    }
    platform_mutex_unlock(&r->lock);

    if (n > 0 && slots) {
        PsVersionCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.rec = r;
        ctx.slots = slots;
        ctx.n = n;
        ctx.timeout_ms = timeout_ms;
        atomic_store(&ctx.next, 0);

        int nv = nthreads;
        if (nv > n) nv = n;
        if (nv > 8) nv = 8;
        if (nv < 1) nv = 1;

        platform_thread_t th[8];
        int created[8] = {0};
        int started = 0;
        for (int i = 0; i < nv; i++) {
            if (platform_thread_create(&th[i], _version_worker, &ctx) == 0) {
                created[i] = 1;
                started++;
            }
        }
        if (started == 0) {
            _version_worker(&ctx);   /* thread yok: sıralı çalıştır */
        } else {
            for (int i = 0; i < nv; i++)
                if (created[i]) pthread_join(th[i], NULL);
        }
    }

    free(slots);

    platform_mutex_lock(&r->lock);
    d->versioning = 0;
    d->total_vulns_found = 0;
    for (int i = 0; i < d->ports_count; i++)
        d->total_vulns_found += d->ports[i].vuln_count;
    d->generation++;
    platform_mutex_unlock(&r->lock);
}

static void _run_target(PsTargetRecord *r, const SessionData *sd,
                        const PsTiming *tm, int nthreads, int vthreads) {
    if (_session_cancelled(r)) {
        _mark_cancelled(r);
        return;
    }

    platform_mutex_lock(&r->lock);
    r->data.is_scanning   = 1;
    r->data.scan_complete = 0;
    r->data.cancelled     = 0;
    r->data.generation++;
    platform_mutex_unlock(&r->lock);

    double t0 = _get_time_ms();
    int total = sd->port_count;
    if (total <= 0) {
        platform_mutex_lock(&r->lock);
        r->data.is_scanning = 0;
        r->data.scan_complete = 1;
        r->data.generation++;
        platform_mutex_unlock(&r->lock);
        return;
    }
    int *ports = (int *)malloc((size_t)total * sizeof(int));
    if (!ports) {
        platform_mutex_lock(&r->lock);
        r->data.is_scanning = 0;
        r->data.scan_complete = 1;
        r->data.generation++;
        platform_mutex_unlock(&r->lock);
        return;
    }
    memcpy(ports, sd->ports, (size_t)total * sizeof(int));

    uint32_t shseed = (uint32_t)_get_time_ms() ^ (uint32_t)(uintptr_t)r;
    if (sd->stealth.randomize_port_order)
        _shuffle_ports(ports, total, &shseed);

    int nt = _clamp_int(nthreads, 1, total);
    PsWorker *ws = (PsWorker *)calloc((size_t)nt, sizeof(PsWorker));
    platform_thread_t *ths = (platform_thread_t *)calloc((size_t)nt,
                                                         sizeof(platform_thread_t));
    unsigned char *created = (unsigned char *)calloc((size_t)nt, 1);

    if (!ws || !ths || !created) {
        free(ws); free(ths); free(created); free(ports);
        platform_mutex_lock(&r->lock);
        r->data.is_scanning = 0;
        r->data.scan_complete = 1;
        r->data.generation++;
        platform_mutex_unlock(&r->lock);
        return;
    }

    int pt = total / nt;
    int rm = total % nt;
    int idx = 0;

    for (int i = 0; i < nt; i++) {
        int cnt = pt + (i < rm ? 1 : 0);
        if (cnt <= 0) continue;

        PsWorker *w = &ws[i];
        w->rec      = r;
        w->sd       = sd;
        w->tm       = *tm;
        w->ports    = ports;
        w->start    = idx;
        w->count    = cnt;
        w->nthreads = nt;
        w->seed     = (uint32_t)_get_time_ms()
                      ^ (uint32_t)(i * 2654435761u)
                      ^ (uint32_t)(uintptr_t)w;

        /* Soketler ana thread'de açılır; worker yalnız kullanır. */
        _worker_open(w);

        if (platform_thread_create(&ths[i], _worker, w) == 0) {
            created[i] = 1;
        } else {
            /* Thread açılamazsa bu dilimi sırayla çalıştır. */
            _worker(w);
        }
        idx += cnt;
    }

    for (int i = 0; i < nt; i++) {
        if (created[i]) pthread_join(ths[i], NULL);
        _worker_close(&ws[i]);
    }

    free(ws);
    free(ths);
    free(created);
    free(ports);

    /* Sürüm tespiti: yalnız TCP tabanlı taramalarda ve açık port varsa. */
    if (sd->stealth.service_detect && sd->type != PS_SCAN_UDP &&
        sd->type != PS_SCAN_IP_PROTO) {
        int vtmo = (int)(1200.0 * tm->timeout_mult);
        if (vtmo < 400) vtmo = 400;
        if (vtmo > 4000) vtmo = 4000;
        _run_version_phase(r, vtmo, vthreads);
    }

    long long sent = atomic_load(&r->packets_sent);
    double elapsed = (_get_time_ms() - t0) / 1000.0;

    platform_mutex_lock(&r->lock);
    PortScanResults *d = &r->data;
    d->scan_time_sec = elapsed;
    d->actual_pps    = elapsed > 0.0 ? (double)sent / elapsed : 0.0;
    d->packets_sent  = (int)sent;
    d->decoys_sent   = atomic_load(&r->decoys_sent);
    d->is_scanning   = 0;
    d->scan_complete = 1;
    d->cancelled     = (atomic_load(&r->cancel) ||
                        atomic_load(&g_session_cancel)) ? 1 : 0;
    d->total_vulns_found = 0;
    for (int i = 0; i < d->ports_count; i++)
        d->total_vulns_found += d->ports[i].vuln_count;
    d->generation++;
    platform_mutex_unlock(&r->lock);
}

/* ---------- Oturum yöneticisi ---------- */
typedef struct {
    PsTargetRecord     *rec;
    const SessionData  *sd;
    PsTiming            tm;
    int                 nthreads;
    int                 vthreads;
} TargetRun;

static void *_target_runner(void *arg) {
    TargetRun *tr = (TargetRun *)arg;
    _run_target(tr->rec, tr->sd, &tr->tm, tr->nthreads, tr->vthreads);
    return NULL;
}

static void *_session_manager(void *arg) {
    SessionData *sd = (SessionData *)arg;
    PsTiming tm;
    _resolve_timing(&sd->stealth, &tm);
    _pacer_init(tm.max_rate, tm.min_rate);

    int n = sd->target_count;

    if (sd->mode == PS_MODE_PARALLEL) {
        /*
         * Thread bütçesi: aynı anda en fazla PS_THREAD_BUDGET hedef,
         * her biri en fazla tm.threads worker. Böylece tek bir hedef
         * bütçenin tamamını tüketemez ve 256 hedefte thread patlaması
         * yaşanmaz; kalan hedefler dalgalar hâlinde işlenir.
         */
        int wave = n < PS_THREAD_BUDGET ? n : PS_THREAD_BUDGET;
        if (wave < 1) wave = 1;

        TargetRun *runs = (TargetRun *)calloc((size_t)wave, sizeof(TargetRun));
        platform_thread_t *ths = (platform_thread_t *)calloc((size_t)wave,
                                                             sizeof(platform_thread_t));
        unsigned char *created = (unsigned char *)calloc((size_t)wave, 1);

        int per = PS_THREAD_BUDGET / wave;
        per = _clamp_int(per, 1, tm.threads);
        int vth = _clamp_int(8 / wave, 1, 6);

        if (runs && ths && created) {
            PsTargetRecord *cur = g_targets;
            while (cur && !atomic_load(&g_session_cancel)) {
                int tc = 0;
                while (cur && tc < wave) {
                    runs[tc].rec      = cur;
                    runs[tc].sd       = sd;
                    runs[tc].tm       = tm;
                    runs[tc].nthreads = per;
                    runs[tc].vthreads = vth;
                    if (platform_thread_create(&ths[tc], _target_runner,
                                               &runs[tc]) == 0) {
                        created[tc] = 1;
                    } else {
                        _run_target(cur, sd, &tm, per, vth);
                    }
                    tc++;
                    cur = cur->next;
                }
                for (int i = 0; i < tc; i++) {
                    if (created[i]) pthread_join(ths[i], NULL);
                    created[i] = 0;
                }
            }
        } else {
            /* Bellek yetersiz: sıralı moda düş. */
            for (PsTargetRecord *r = g_targets; r; r = r->next) {
                if (atomic_load(&g_session_cancel)) break;
                _run_target(r, sd, &tm, tm.threads, 6);
            }
        }
        free(runs);
        free(ths);
        free(created);
    } else {
        /* Sıralı kuyruk: bir hedef bitmeden sonraki başlamaz. */
        for (PsTargetRecord *r = g_targets; r; r = r->next) {
            if (atomic_load(&g_session_cancel)) break;
            _run_target(r, sd, &tm, tm.threads, 6);
        }
    }

    if (atomic_load(&g_session_cancel)) {
        for (PsTargetRecord *r = g_targets; r; r = r->next) {
            int complete;
            platform_mutex_lock(&r->lock);
            complete = r->data.scan_complete;
            platform_mutex_unlock(&r->lock);
            if (!complete) _mark_cancelled(r);
        }
    }

    _pacer_destroy();

    atomic_store(&g_session_running, 0);
    free(sd->ports);
    free(sd->ips);
    free(sd);
    return NULL;
}

/* ---------- Port listesi çözümleme ---------- */
static int _resolve_ports(const PortSpec *spec, PortScanType type,
                          int **out_ports, int *out_count,
                          char *err, size_t err_sz) {
    int maxp = (type == PS_SCAN_IP_PROTO) ? 255 : 65535;

    unsigned char *seen = (unsigned char *)calloc(65536, 1);
    if (!seen) {
        PS_ERR("Bellek yetersiz");
        return 0;
    }
    int n = 0;

    if (spec->kind == PS_SPEC_TOP) {
        if (type == PS_SCAN_IP_PROTO) {
            for (int i = 0; i < PS_TOP_PROTOCOL_COUNT; i++) {
                int v = g_top_protocols[i];
                if (v >= 1 && v <= maxp && !seen[v]) { seen[v] = 1; n++; }
            }
        } else {
            int c = spec->top_count;
            if (c <= 0 || c > PS_TOP_PORTS_COUNT) c = PS_TOP_PORTS_COUNT;
            for (int i = 0; i < c; i++) {
                int v = g_top_ports[i];
                if (v >= 1 && v <= maxp && !seen[v]) { seen[v] = 1; n++; }
            }
        }
    } else if (spec->kind == PS_SPEC_RANGE) {
        int a = spec->start_port;
        int b = spec->end_port;
        if (a < 1 || a > maxp || b < 1 || b > maxp || b < a) {
            PS_ERR("Geçersiz port aralığı (%d-%d)", a, b);
            free(seen);
            return 0;
        }
        for (int v = a; v <= b; v++) {
            if (!seen[v]) {
                seen[v] = 1;
                n++;
                if (n > PS_MAX_SCAN_PORTS) {
                    PS_ERR("En fazla %d port destekleniyor", PS_MAX_SCAN_PORTS);
                    free(seen);
                    return 0;
                }
            }
        }
    } else {
        for (int i = 0; i < spec->count; i++) {
            int v = spec->ports[i];
            if (v < 1 || v > maxp) continue;
            if (!seen[v]) {
                seen[v] = 1;
                n++;
                if (n > PS_MAX_PORTS) {
                    PS_ERR("En fazla %d port destekleniyor", PS_MAX_PORTS);
                    free(seen);
                    return 0;
                }
            }
        }
    }

    if (n <= 0) {
        PS_ERR("Port listesi boş");
        free(seen);
        return 0;
    }

    int *arr = (int *)malloc((size_t)n * sizeof(int));
    if (!arr) {
        PS_ERR("Bellek yetersiz");
        free(seen);
        return 0;
    }
    int k = 0;
    for (int v = 1; v <= maxp; v++)
        if (seen[v]) arr[k++] = v;
    free(seen);

    *out_ports = arr;
    *out_count = k;
    return 1;
}

/* ---------- Public: yaşam döngüsü ---------- */
void portscan_init(void) {
    if (g_initialized) return;
    platform_mutex_init(&g_cfg_lock);
    platform_mutex_init(&g_targets_lock);
    g_stealth = (StealthConfig)STEALTH_CONFIG_DEFAULT;
    g_targets = NULL;
    g_target_count = 0;
    g_session_thread_valid = 0;
    atomic_store(&g_session_running, 0);
    atomic_store(&g_session_cancel, 0);
    g_initialized = 1;
}

void portscan_cleanup(void) {
    if (!g_initialized) return;

    portscan_stop();

    platform_mutex_lock(&g_targets_lock);
    int has_thread = g_session_thread_valid;
    platform_thread_t th = g_session_thread;
    g_session_thread_valid = 0;
    platform_mutex_unlock(&g_targets_lock);

    if (has_thread) pthread_join(th, NULL);

    platform_mutex_lock(&g_targets_lock);
    _free_targets_locked();
    platform_mutex_unlock(&g_targets_lock);

    platform_mutex_destroy(&g_targets_lock);
    platform_mutex_destroy(&g_cfg_lock);
    g_initialized = 0;
}

void portscan_set_stealth(StealthConfig cfg) {
    cfg.timing_template = _clamp_int(cfg.timing_template, 0, PS_TIMING_LEVELS - 1);
    cfg.decoy_count     = _clamp_int(cfg.decoy_count, 0, PS_MAX_DECOYS);
    cfg.ttl_min         = _clamp_int(cfg.ttl_min, 1, 255);
    cfg.ttl_max         = _clamp_int(cfg.ttl_max, 1, 255);
    if (cfg.ttl_max < cfg.ttl_min) cfg.ttl_max = cfg.ttl_min;
    cfg.min_delay_ms    = (cfg.min_delay_ms < 0)    ? -1 : _clamp_int(cfg.min_delay_ms, 0, 600000);
    cfg.max_delay_ms    = (cfg.max_delay_ms < 0)    ? -1 : _clamp_int(cfg.max_delay_ms, 0, 600000);
    cfg.jitter_percent  = (cfg.jitter_percent < 0)  ? -1 : _clamp_int(cfg.jitter_percent, 0, 100);
    cfg.max_retransmits = (cfg.max_retransmits < 0) ? -1 : _clamp_int(cfg.max_retransmits, 0, 10);
    cfg.min_rate        = (cfg.min_rate < 0)        ? -1 : _clamp_int(cfg.min_rate, 0, 1000000);
    cfg.max_rate        = (cfg.max_rate < 0)        ? -1 : _clamp_int(cfg.max_rate, 0, 1000000);

    for (int i = 0; i < PS_MAX_DECOYS; i++) {
        struct in_addr a;
        if (cfg.decoy_ips[i][0] &&
            inet_pton(AF_INET, cfg.decoy_ips[i], &a) != 1)
            cfg.decoy_ips[i][0] = '\0';
    }

    platform_mutex_lock(&g_cfg_lock);
    g_stealth = cfg;
    platform_mutex_unlock(&g_cfg_lock);
}

int portscan_get_stealth(StealthConfig *out) {
    if (!out || !g_initialized) return 0;
    platform_mutex_lock(&g_cfg_lock);
    *out = g_stealth;
    platform_mutex_unlock(&g_cfg_lock);
    return 1;
}

/* ---------- Public: çoklu hedef başlatma ---------- */
int portscan_start_multi(const char **targets, int target_count,
                         PortScanType type, const PortSpec *port_spec,
                         ScanConcurrencyMode mode) {
    if (!g_initialized || !targets || target_count <= 0 ||
        target_count > PS_MAX_TARGETS || !port_spec ||
        type < 0 || type >= PS_SCAN_TYPE_COUNT)
        return 0;

    for (int i = 0; i < target_count; i++) {
        struct in_addr a;
        if (!targets[i] || inet_pton(AF_INET, targets[i], &a) != 1)
            return 0;
    }

    int *ports = NULL;
    int port_count = 0;
    char err[128] = {0};
    if (!_resolve_ports(port_spec, type, &ports, &port_count, err, sizeof(err)))
        return 0;

    char (*ips)[MAX_IP_LEN] = (char (*)[MAX_IP_LEN])
        calloc((size_t)target_count, MAX_IP_LEN);
    if (!ips) { free(ports); return 0; }
    for (int i = 0; i < target_count; i++) {
        strncpy(ips[i], targets[i], MAX_IP_LEN - 1);
        ips[i][MAX_IP_LEN - 1] = '\0';
    }

    StealthConfig cfg;
    platform_mutex_lock(&g_cfg_lock);
    cfg = g_stealth;
    platform_mutex_unlock(&g_cfg_lock);

    platform_mutex_lock(&g_targets_lock);
    if (atomic_load(&g_session_running)) {
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;   /* lock altında state kontrolü: oturum zaten çalışıyor */
    }
    int has_old = g_session_thread_valid;
    platform_thread_t old_thread = g_session_thread;
    platform_mutex_unlock(&g_targets_lock);

    /* Önceki (bitmiş) yönetici thread'inin kaynaklarını topla. */
    if (has_old) pthread_join(old_thread, NULL);

    platform_mutex_lock(&g_targets_lock);
    if (atomic_load(&g_session_running)) {
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;
    }

    _free_targets_locked();

    PsTargetRecord *tail = NULL;
    for (int i = 0; i < target_count; i++) {
        PsTargetRecord *r = (PsTargetRecord *)calloc(1, sizeof(*r));
        if (!r) break;
        strncpy(r->target_ip, ips[i], MAX_IP_LEN - 1);
        r->ip_addr = inet_addr(r->target_ip);
        platform_mutex_init(&r->lock);
        platform_mutex_init(&r->rtt_lock);
        atomic_store(&r->cancel, 0);
        atomic_store(&r->packets_sent, 0);
        atomic_store(&r->decoys_sent, 0);
        r->data.ports = NULL;
        r->data.ports_capacity = 0;

        if (tail) tail->next = r;
        else      g_targets = r;
        tail = r;
        g_target_count++;
    }

    SessionData *sd = (SessionData *)calloc(1, sizeof(*sd));
    if (!sd) {
        _free_targets_locked();
        platform_mutex_unlock(&g_targets_lock);
        free(ips);
        free(ports);
        return 0;
    }
    sd->ips          = ips;
    sd->target_count = g_target_count;
    sd->type         = type;
    sd->ports        = ports;
    sd->port_count   = port_count;
    sd->mode         = mode;
    sd->stealth      = cfg;

    for (PsTargetRecord *r = g_targets; r; r = r->next)
        _reset_record(r, sd);

    atomic_store(&g_session_cancel, 0);
    atomic_store(&g_session_running, 1);

    if (platform_thread_create(&g_session_thread, _session_manager, sd) != 0) {
        atomic_store(&g_session_running, 0);
        _free_targets_locked();
        platform_mutex_unlock(&g_targets_lock);
        free(sd);
        free(ips);
        free(ports);
        return 0;
    }
    g_session_thread_valid = 1;

    platform_mutex_unlock(&g_targets_lock);
    return 1;
}

void portscan_stop(void) {
    if (!g_initialized) return;
    atomic_store(&g_session_cancel, 1);
    platform_mutex_lock(&g_targets_lock);
    for (PsTargetRecord *r = g_targets; r; r = r->next)
        atomic_store(&r->cancel, 1);
    platform_mutex_unlock(&g_targets_lock);
}

int portscan_is_running(void) {
    return atomic_load(&g_session_running) ? 1 : 0;
}

int portscan_session_target_count(void) {
    if (!g_initialized) return 0;
    platform_mutex_lock(&g_targets_lock);
    int n = g_target_count;
    platform_mutex_unlock(&g_targets_lock);
    return n;
}

/* ---------- Public: sonuç okuma ---------- */
static PsTargetRecord *_find_target_locked(const char *ip) {
    for (PsTargetRecord *r = g_targets; r; r = r->next)
        if (strcmp(r->target_ip, ip) == 0) return r;
    return NULL;
}

static void _snapshot_copy(const PortScanResults *src, PortScanResults *dst) {
    _free_results_ports(dst);
    *dst = *src;
    dst->ports = NULL;
    dst->ports_count = 0;
    dst->ports_capacity = 0;
    if (src->ports_count > 0 && src->ports) {
        size_t bytes = (size_t)src->ports_count * sizeof(PortResult);
        dst->ports = (PortResult *)malloc(bytes);
        if (dst->ports) {
            memcpy(dst->ports, src->ports, bytes);
            dst->ports_count = src->ports_count;
            dst->ports_capacity = src->ports_count;
        }
    }
}

int portscan_get_results(const char *target_ip, PortScanResults *out) {
    if (!g_initialized || !target_ip || !out) return 0;
    platform_mutex_lock(&g_targets_lock);
    PsTargetRecord *r = _find_target_locked(target_ip);
    if (!r) {
        platform_mutex_unlock(&g_targets_lock);
        return 0;
    }
    platform_mutex_lock(&r->lock);
    _snapshot_copy(&r->data, out);
    platform_mutex_unlock(&r->lock);
    platform_mutex_unlock(&g_targets_lock);
    return 1;
}

int portscan_get_results_if_changed(const char *target_ip,
                                    uint64_t *generation,
                                    PortScanResults *out) {
    if (!g_initialized || !target_ip || !generation || !out) return 0;
    platform_mutex_lock(&g_targets_lock);
    PsTargetRecord *r = _find_target_locked(target_ip);
    if (!r) {
        platform_mutex_unlock(&g_targets_lock);
        return 0;
    }
    platform_mutex_lock(&r->lock);
    if (r->data.generation == *generation) {
        platform_mutex_unlock(&r->lock);
        platform_mutex_unlock(&g_targets_lock);
        return 0;
    }
    _snapshot_copy(&r->data, out);
    *generation = r->data.generation;
    platform_mutex_unlock(&r->lock);
    platform_mutex_unlock(&g_targets_lock);
    return 1;
}

int portscan_get_all_results(PortScanTargetSummary *out, int max) {
    if (!g_initialized || !out || max <= 0) return 0;
    platform_mutex_lock(&g_targets_lock);
    int n = 0;
    for (PsTargetRecord *r = g_targets; r && n < max; r = r->next) {
        platform_mutex_lock(&r->lock);
        PortScanTargetSummary *s = &out[n];
        memset(s, 0, sizeof(*s));
        strncpy(s->target_ip, r->target_ip, MAX_IP_LEN - 1);
        s->scan_type          = r->data.scan_type;
        s->is_scanning        = r->data.is_scanning;
        s->versioning         = r->data.versioning;
        s->scan_complete      = r->data.scan_complete;
        s->cancelled          = r->data.cancelled;
        s->open_count         = r->data.open_count;
        s->closed_count       = r->data.closed_count;
        s->filtered_count     = r->data.filtered_count;
        s->open_filtered_count= r->data.open_filtered_count;
        s->unfiltered_count   = r->data.unfiltered_count;
        s->total_scanned      = r->data.total_scanned;
        s->total_target_ports = r->data.total_target_ports;
        s->results_overflow   = r->data.results_overflow;
        s->degraded_mask      = r->data.degraded_mask;
        s->scan_time_sec      = r->data.scan_time_sec;
        s->generation         = r->data.generation;
        platform_mutex_unlock(&r->lock);
        n++;
    }
    platform_mutex_unlock(&g_targets_lock);
    return n;
}

void portscan_free_results(PortScanResults *out) {
    if (!out) return;
    _free_results_ports(out);
    memset(out, 0, sizeof(*out));
}

/* ---------- Geriye dönük uyumlu sarmalayıcılar ---------- */
void portscan_start(const char *target_ip, PortScanType type,
                    int start_port, int end_port) {
    if (!target_ip) return;
    PortSpec spec;
    portscan_spec_range(&spec, start_port, end_port);
    const char *targets[1] = { target_ip };
    portscan_start_multi(targets, 1, type, &spec, PS_MODE_SEQUENTIAL);
}

void portscan_start_top(const char *target_ip, PortScanType type) {
    if (!target_ip) return;
    PortSpec spec;
    portscan_spec_top(&spec, PS_TOP_PORTS_COUNT);
    const char *targets[1] = { target_ip };
    portscan_start_multi(targets, 1, type, &spec, PS_MODE_SEQUENTIAL);
}

void portscan_start_list(const char *target_ip, PortScanType type,
                         const int *ports, int port_count) {
    if (!target_ip || !ports || port_count <= 0) return;
    PortSpec spec;
    portscan_spec_list(&spec, ports, port_count);
    const char *targets[1] = { target_ip };
    portscan_start_multi(targets, 1, type, &spec, PS_MODE_SEQUENTIAL);
}
