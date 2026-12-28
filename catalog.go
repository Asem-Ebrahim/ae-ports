package main

// Risk says how bad it is when a port can be reached from the internet.
type Risk int

const (
	Normal Risk = iota // meant to be public
	Check              // often left open by accident
	Danger             // should never be public
)

type Service struct {
	Name string
	Risk Risk
	Why  string
}

const (
	database = "Databases should only accept connections from your own servers."
	devtool  = "Development servers have few protections."
	control  = "Anyone who reaches it can try to take over the machine."
)

// Catalog holds the ports that are scanned by default.
var Catalog = map[int]Service{
	20:    {"FTP data", Check, "FTP sends passwords as plain text. Use SFTP."},
	21:    {"FTP", Check, "FTP sends passwords as plain text. Use SFTP."},
	22:    {"SSH", Normal, "Use keys and turn off password login."},
	23:    {"Telnet", Danger, "Telnet sends everything as plain text. Use SSH."},
	25:    {"SMTP", Normal, ""},
	53:    {"DNS", Normal, ""},
	80:    {"HTTP", Normal, ""},
	110:   {"POP3", Check, "Plain text mail. Use port 995."},
	111:   {"RPC bind", Danger, control},
	135:   {"Windows RPC", Danger, control},
	139:   {"NetBIOS", Danger, "Windows file sharing is a common way in for ransomware."},
	143:   {"IMAP", Check, "Plain text mail. Use port 993."},
	161:   {"SNMP", Danger, "It can reveal how the whole network is set up."},
	389:   {"LDAP", Danger, "It can expose your user directory."},
	443:   {"HTTPS", Normal, ""},
	445:   {"SMB", Danger, "Windows file sharing is a common way in for ransomware."},
	465:   {"SMTPS", Normal, ""},
	587:   {"Mail submission", Normal, ""},
	631:   {"Printing", Check, "Printers rarely need to be public."},
	873:   {"rsync", Danger, "It can expose files without a password."},
	993:   {"IMAPS", Normal, ""},
	995:   {"POP3S", Normal, ""},
	1080:  {"SOCKS proxy", Danger, "Strangers can send traffic through your server."},
	1433:  {"SQL Server", Danger, database},
	1521:  {"Oracle", Danger, database},
	1883:  {"MQTT", Check, "Use port 8883 with TLS and a password."},
	2049:  {"NFS", Danger, "It can expose files without a password."},
	2181:  {"ZooKeeper", Danger, control},
	2375:  {"Docker API", Danger, "Without TLS, anyone who reaches it controls the machine."},
	2376:  {"Docker API with TLS", Check, control},
	2379:  {"etcd", Danger, database},
	3000:  {"Development server", Check, devtool},
	3001:  {"Development server", Check, devtool},
	3306:  {"MySQL", Danger, database},
	3389:  {"Remote Desktop", Danger, "It is under constant password guessing. Put it behind a VPN."},
	4200:  {"Angular server", Check, devtool},
	5000:  {"Development server", Check, devtool},
	5173:  {"Vite server", Check, devtool},
	5432:  {"PostgreSQL", Danger, database},
	5601:  {"Kibana", Danger, database},
	5672:  {"RabbitMQ", Danger, database},
	5900:  {"VNC", Danger, control},
	5984:  {"CouchDB", Danger, database},
	5985:  {"WinRM", Danger, control},
	6379:  {"Redis", Danger, database},
	6443:  {"Kubernetes API", Check, control},
	7474:  {"Neo4j", Danger, database},
	8000:  {"Development server", Check, devtool},
	8080:  {"HTTP alternative", Check, "Often an admin page or a server without HTTPS."},
	8081:  {"HTTP alternative", Check, "Often an admin page or a server without HTTPS."},
	8086:  {"InfluxDB", Danger, database},
	8443:  {"HTTPS alternative", Check, "Often an admin page."},
	8888:  {"Jupyter", Danger, "A notebook runs any code that is typed into it."},
	9000:  {"PHP-FPM or admin tool", Danger, control},
	9042:  {"Cassandra", Danger, database},
	9090:  {"Prometheus or admin tool", Check, "It can reveal how your servers are set up."},
	9092:  {"Kafka", Danger, database},
	9200:  {"Elasticsearch", Danger, database},
	9229:  {"Node.js debugger", Danger, "A debugger runs any code it is sent."},
	10250: {"Kubernetes node", Danger, control},
	11211: {"Memcached", Danger, database},
	11434: {"Ollama", Danger, "Strangers can use your AI models and your hardware."},
	15672: {"RabbitMQ admin", Danger, control},
	27017: {"MongoDB", Danger, database},
}
