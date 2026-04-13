const SUBDOMAINS: &str = "\
www,mail,ftp,webmail,smtp,pop,ns1,ns2,ns3,ns4,imap,test,admin,dev,staging,\
api,app,blog,cdn,cloud,cpanel,dashboard,db,demo,dns,docs,email,forum,git,\
gitlab,grafana,help,home,host,hub,jenkins,jira,ldap,login,m,manage,monitor,\
mx,mysql,new,old,panel,portal,preview,prod,proxy,remote,repo,search,secure,\
server,shop,sso,stage,static,stats,status,store,support,svn,sync,time,tools,\
update,upload,vault,vpn,webdisk,wiki,www2,autodiscover,autoconfig,beta,\
calendar,chat,ci,cms,confluence,console,crm,data,deploy,development,devops,\
docker,download,elastic,exchange,files,firewall,ftp2,gateway,gw,img,images,\
internal,intranet,k8s,kafka,kibana,kubernetes,lab,labs,legacy,lib,list,\
local,log,logs,media,memcached,metrics,minio,mobile,mongodb,mq,nagios,nas,\
net,network,nexus,node,ntp,office,ops,oracle,owa,pma,pop3,postgres,\
prometheus,puppet,queue,rabbitmq,rdp,redis,registry,relay,report,reports,\
rest,router,s3,sandbox,sentry,service,services,sftp,share,site,smtp2,solr,\
sonar,spark,sql,ssh,ssl,staging2,storage,stream,test2,testing,ticket,\
tickets,traefik,video,voip,web,web2,webapi,weblog,webproxy,ws,zabbix,\
auth,backup,build,cache2,cert,certs,code,config,connect,core,corp,\
customers,debug,demo2,desk,dir,directory,edge,erp,events,external,extra,\
feed,fs,go,graph,health,hook,hooks,id,infra,iot,ip,it,jobs,jump,key,\
keys,link,live,load,mail2,master,matrix,mc,meet,mirror,mon,monitoring,\
msg,mx2,my,notify,ns,ns5,observability,open,origin,pages,pay,payment,\
pki,platform,play,pm,prd,private,priv,pt,pub,push,px,qa,r,raw,read,\
ref,release,res,run,salt,sap,scan,sec,siem,sign,signals,sit,snap,\
soc,social,software,splunk,srv,stg,sub,sys,tap,tcp,temp,tenant,tf,\
token,trace,trunk,tst,turn,tx,uat,udp,ui,unix,up,v,v1,v2,vault2,\
verify,vip,vm,vpn2,waf,watch,wg,work,worker,www3,x,xml,zone";

const DIRECTORIES: &str = "\
admin,administrator,api,app,assets,auth,backup,bin,blog,cache,cgi-bin,\
cms,config,console,cp,css,dashboard,data,db,debug,dev,dist,doc,docs,\
download,downloads,editor,env,error,export,feed,file,files,fonts,git,\
graphql,health,healthcheck,help,home,html,images,img,import,include,\
index,info,install,internal,js,json,keys,lib,log,login,logout,logs,\
manage,management,media,metrics,monitor,new,old,page,panel,phpmyadmin,\
phpinfo,ping,portal,private,profile,public,readme,register,reset,rest,\
robots.txt,rss,script,scripts,search,secret,secrets,secure,server,\
server-status,service,services,settings,setup,shell,signin,signup,\
sitemap,sitemap.xml,sql,staff,staging,static,stats,status,storage,style,\
styles,swagger,sys,system,tag,temp,template,templates,test,testing,tmp,\
token,tools,trace,upload,uploads,user,users,v1,v2,v3,vendor,version,\
video,web,webhook,webmail,widget,wiki,wp-admin,wp-content,wp-includes,\
wp-login,wp-login.php,xmlrpc,xmlrpc.php,.env,.git,.git/config,.git/HEAD,\
.htaccess,.htpasswd,.well-known,.well-known/security.txt,actuator,\
actuator/health,actuator/env,actuator/info,api/v1,api/v2,api/docs,\
api/swagger,api/graphql,graphiql,playground,_debug,_status,_health,\
.docker,.aws,.ssh/authorized_keys,backup.sql,backup.zip,db.sql,dump.sql,\
wp-config.php,web.config,config.php,config.yml,config.json,.DS_Store,\
crossdomain.xml,clientaccesspolicy.xml,_cat/indices,_cluster/health,\
_nodes,cron,crontab,error_log,access_log,debug.log";

pub fn load_subdomain_wordlist(path: &Option<String>) -> Vec<String> {
    match path {
        Some(p) => load_file(p),
        None => parse_builtin(SUBDOMAINS),
    }
}

pub fn load_directory_wordlist(path: &Option<String>) -> Vec<String> {
    match path {
        Some(p) => load_file(p),
        None => parse_builtin(DIRECTORIES),
    }
}

fn parse_builtin(data: &str) -> Vec<String> {
    data.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn load_file(path: &str) -> Vec<String> {
    match std::fs::read_to_string(path) {
        Ok(content) => content
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect(),
        Err(e) => {
            eprintln!("  [!] failed to read wordlist {}: {}", path, e);
            std::process::exit(1);
        }
    }
}
