/* ═══════════════════════════════════════════════════
   ZENTHRA — PLAYBOOK ENGINE
   Per-CVE playbooks with:
   - Remediation plans (phased)
   - Exact fix commands (shell, kubectl, apt, npm…)
   - Verification commands
   - Rollback steps
   - Interim mitigations
═══════════════════════════════════════════════════ */

var PlaybookEngine = (function () {

  /* ══════════════════════════════════
     PLAYBOOK LIBRARY
     Keyed by CVE ID. Falls back to
     package-type templates if no
     exact match exists.
  ══════════════════════════════════ */
  var PLAYBOOKS = {

    /* ── XZ Utils Supply Chain Backdoor ── */
    'CVE-2024-3094': {
      title:    'XZ Utils Supply Chain Backdoor — Unauthenticated RCE',
      type:     'supply-chain',
      priority: 'P0',
      sla:      '4 hours',
      overview: 'XZ Utils 5.6.0–5.6.1 contain a malicious backdoor allowing unauthenticated RCE via SSH. This is a supply chain compromise — the malicious code was deliberately injected into the release.',
      phases: [
        {
          phase: 'Phase 1 — Immediate containment (0–30 min)',
          steps: [
            'Isolate payments-api-prod from public traffic (WAF or firewall)',
            'Block inbound SSH (port 22) on the affected host at the network level',
            'Revoke all SSH keys that may have been exposed',
            'Alert security leadership — this is a P0 incident'
          ],
          commands: [
            { label: 'Check installed xz version', shell: 'bash', cmd: 'xz --version\ndpkg -l | grep xz-utils' },
            { label: 'Block SSH at firewall (ufw)', shell: 'bash', cmd: 'sudo ufw deny 22/tcp\nsudo ufw status' },
            { label: 'Block SSH at firewall (iptables)', shell: 'bash', cmd: 'sudo iptables -I INPUT -p tcp --dport 22 -j DROP' }
          ]
        },
        {
          phase: 'Phase 2 — Patch (30 min – 2 hours)',
          steps: [
            'Downgrade xz-utils to a safe version (≤5.4.6 or ≥5.6.2)',
            'Verify the downgrade was successful',
            'Restart sshd to eliminate any backdoor in memory',
            'Audit all running processes for anomalies'
          ],
          commands: [
            { label: 'Downgrade xz-utils (Debian/Ubuntu)', shell: 'bash', cmd: 'sudo apt-get install xz-utils=5.4.1-0.2\ndpkg -l | grep xz-utils' },
            { label: 'Downgrade xz-utils (RHEL/CentOS)', shell: 'bash', cmd: 'sudo dnf downgrade xz\nrpm -q xz' },
            { label: 'Restart SSH daemon', shell: 'bash', cmd: 'sudo systemctl restart sshd\nsudo systemctl status sshd' },
            { label: 'Check for suspicious processes', shell: 'bash', cmd: 'ps aux | grep -E "xz|sshd"\nnetstat -tlnp | grep :22' }
          ]
        },
        {
          phase: 'Phase 3 — Verify & harden (2–4 hours)',
          steps: [
            'Confirm safe xz version is running',
            'Audit SSH login history for unauthorized access',
            'Rotate all SSH keys on the host',
            'Re-enable SSH access with new keys',
            'Re-scan to confirm remediation'
          ],
          commands: [
            { label: 'Verify safe version', shell: 'bash', cmd: 'xz --version\n# Should be 5.4.x or 5.6.2+' },
            { label: 'Audit SSH login history', shell: 'bash', cmd: 'last -n 50\njournalctl -u sshd --since "72 hours ago" | grep -i "accept\\|fail"' },
            { label: 'Rotate SSH authorized_keys', shell: 'bash', cmd: 'cat /dev/null > ~/.ssh/authorized_keys\n# Re-add only trusted public keys' }
          ]
        }
      ],
      interim: [
        'Disable SSH access entirely and use console/bastion for admin access',
        'Deploy WAF rule blocking inbound port 22 at load balancer',
        'Enable enhanced logging on the affected host'
      ],
      rollback: [
        'If downgrade causes dependency issues: sudo apt-get -f install',
        'If SSH breaks: access via cloud console or serial console',
        'Restore from a known-good snapshot taken before 5.6.x was installed'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'https://www.openwall.com/lists/oss-security/2024/03/29/4']
    },

    /* ── Log4Shell ── */
    'CVE-2021-44228': {
      title:    'Log4Shell — JNDI Injection RCE in Apache Log4j2',
      type:     'rce',
      priority: 'P0',
      sla:      '24 hours',
      overview: 'Apache Log4j2 versions 2.0–2.14.1 allow unauthenticated RCE via JNDI lookup in log messages. If any externally-sourced data flows through Log4j, this is exploitable.',
      phases: [
        {
          phase: 'Phase 1 — Immediate mitigation (0–1 hour)',
          steps: [
            'Set JVM flag to disable JNDI lookups immediately (no restart needed on some versions)',
            'Add WAF rule to block ${jndi: patterns in inbound requests',
            'Block outbound LDAP/RMI (port 389, 1099) at the firewall'
          ],
          commands: [
            { label: 'Set JVM mitigation flag (add to startup args)', shell: 'bash', cmd: 'export JAVA_OPTS="$JAVA_OPTS -Dlog4j2.formatMsgNoLookups=true"\n# Or add to your application startup script' },
            { label: 'Block outbound LDAP at firewall', shell: 'bash', cmd: 'sudo iptables -A OUTPUT -p tcp --dport 389 -j DROP\nsudo iptables -A OUTPUT -p tcp --dport 1099 -j DROP' },
            { label: 'Scan logs for exploitation attempts', shell: 'bash', cmd: 'grep -r "\\${jndi:" /var/log/\ngrep -r "\\${\\${" /var/log/' }
          ]
        },
        {
          phase: 'Phase 2 — Upgrade Log4j2 (1–8 hours)',
          steps: [
            'Upgrade log4j-core to ≥ 2.17.1 (Java 8+) or 2.12.4 (Java 7)',
            'Update all log4j dependencies including transitive ones',
            'Rebuild and redeploy the application',
            'Verify the new version is active'
          ],
          commands: [
            { label: 'Update Maven pom.xml', shell: 'xml', cmd: '<dependency>\n  <groupId>org.apache.logging.log4j</groupId>\n  <artifactId>log4j-core</artifactId>\n  <version>2.17.1</version>\n</dependency>' },
            { label: 'Update Gradle build.gradle', shell: 'groovy', cmd: "implementation 'org.apache.logging.log4j:log4j-core:2.17.1'" },
            { label: 'Verify Log4j version in JAR', shell: 'bash', cmd: "find / -name 'log4j-core-*.jar' 2>/dev/null\n# Should show 2.17.1 or higher" },
            { label: 'Check for nested vulnerable deps', shell: 'bash', cmd: 'mvn dependency:tree | grep log4j\n# Or: gradle dependencies | grep log4j' }
          ]
        },
        {
          phase: 'Phase 3 — Verify & monitor (8–24 hours)',
          steps: [
            'Confirm upgraded version is running in production',
            'Review logs for any successful JNDI callbacks before the patch',
            'Check for indicators of compromise (reverse shells, new processes)',
            'Re-scan to confirm vulnerability is resolved'
          ],
          commands: [
            { label: 'Verify running version', shell: 'bash', cmd: 'find /opt /app -name "log4j*.jar" | xargs -I{} unzip -p {} META-INF/MANIFEST.MF | grep Implementation-Version' },
            { label: 'Check for IOCs — outbound connections', shell: 'bash', cmd: 'netstat -anp | grep ESTABLISHED\njournalctl --since "7 days ago" | grep -E "LDAP|jndi|1099|389"' }
          ]
        }
      ],
      interim: [
        'Set -Dlog4j2.formatMsgNoLookups=true in all JVM startup args',
        'Deploy WAF rule: block requests containing ${jndi:',
        'Block outbound TCP 389 and 1099 at network edge'
      ],
      rollback: [
        'If upgrade breaks compatibility: revert to Log4j 2.16.0 (no JNDI at all)',
        'If JVM flag causes issues: remove the flag and rely on WAF as interim',
        'Redeploy previous application build and re-apply WAF rules'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228', 'https://logging.apache.org/log4j/2.x/security.html']
    },

    /* ── Spring4Shell ── */
    'CVE-2022-22965': {
      title:    'Spring4Shell — Spring Framework RCE via ClassLoader',
      type:     'rce',
      priority: 'P0',
      sla:      '24 hours',
      overview: 'Spring Framework 5.3.0–5.3.17 allows RCE via classLoader manipulation through @RequestMapping endpoints with DataBinder. Affects Spring Boot apps on Tomcat with JDK 9+.',
      phases: [
        {
          phase: 'Phase 1 — Immediate mitigation (0–2 hours)',
          steps: [
            'Deploy WAF rule to block requests setting class.classLoader parameters',
            'Enable Spring Security to reject suspicious request parameters',
            'Check Tomcat access logs for exploit attempts'
          ],
          commands: [
            { label: 'Add Spring Security disallowed fields (Java config)', shell: 'java', cmd: '@InitBinder\npublic void setAllowedFields(WebDataBinder dataBinder) {\n  String[] denylist = {"class.*", "Class.*", "*.class.*", "*.Class.*"};\n  dataBinder.setDisallowedFields(denylist);\n}' },
            { label: 'Scan Tomcat logs for exploit attempts', shell: 'bash', cmd: 'grep -i "class.module.classLoader\\|class.classLoader" /var/log/tomcat*/access_log.*' }
          ]
        },
        {
          phase: 'Phase 2 — Upgrade Spring Framework (2–8 hours)',
          steps: [
            'Upgrade spring-core and spring-webmvc to ≥ 5.3.18',
            'Or upgrade Spring Boot to ≥ 2.6.6',
            'Rebuild and redeploy the application',
            'Verify the patch is active'
          ],
          commands: [
            { label: 'Update Maven pom.xml (Spring Boot)', shell: 'xml', cmd: '<parent>\n  <groupId>org.springframework.boot</groupId>\n  <artifactId>spring-boot-starter-parent</artifactId>\n  <version>2.6.6</version>\n</parent>' },
            { label: 'Update Maven (Spring Framework direct)', shell: 'xml', cmd: '<dependency>\n  <groupId>org.springframework</groupId>\n  <artifactId>spring-core</artifactId>\n  <version>5.3.18</version>\n</dependency>' },
            { label: 'Verify patch', shell: 'bash', cmd: 'mvn dependency:tree | grep spring-core\n# Should show 5.3.18 or higher' }
          ]
        }
      ],
      interim: [
        'Add @InitBinder with setDisallowedFields to all @Controllers',
        'WAF rule: block params matching class.* or classLoader.*',
        'Disable Tomcat default servlet if not needed'
      ],
      rollback: [
        'Revert to previous Spring Boot version',
        'Reapply WAF rules as interim mitigation',
        'Rollback deployment and monitor'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-22965', 'https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement']
    },

    /* ── nginx Command Injection ── */
    'CVE-2024-3400': {
      title:    'nginx Ingress Command Injection — Internet-facing RCE',
      type:     'rce',
      priority: 'P0',
      sla:      '4 hours',
      overview: 'Command injection vulnerability in nginx configuration parsing allows unauthenticated RCE on the ingress controller. This is your public-facing entry point.',
      phases: [
        {
          phase: 'Phase 1 — Immediate containment (0–30 min)',
          steps: [
            'Scale down or isolate the nginx ingress controller',
            'Enable emergency maintenance page via alternative path',
            'Block suspicious inbound traffic at upstream firewall/CDN'
          ],
          commands: [
            { label: 'Scale down ingress controller (Kubernetes)', shell: 'bash', cmd: 'kubectl scale deployment nginx-ingress-controller -n ingress-nginx --replicas=0' },
            { label: 'Check current nginx version', shell: 'bash', cmd: 'nginx -v\n# Or in K8s:\nkubectl exec -n ingress-nginx <pod-name> -- nginx -v' },
            { label: 'View running ingress pods', shell: 'bash', cmd: 'kubectl get pods -n ingress-nginx\nkubectl describe pod -n ingress-nginx' }
          ]
        },
        {
          phase: 'Phase 2 — Patch nginx (30 min – 3 hours)',
          steps: [
            'Update nginx ingress controller image to ≥ 1.25.4',
            'Redeploy the ingress controller',
            'Verify the new version is running',
            'Restore traffic routing'
          ],
          commands: [
            { label: 'Update ingress controller image (Helm)', shell: 'bash', cmd: 'helm upgrade ingress-nginx ingress-nginx/ingress-nginx \\\n  --namespace ingress-nginx \\\n  --set controller.image.tag=v1.9.4\n\nhelmChart version maps to nginx 1.25.4+' },
            { label: 'Update ingress controller (kubectl)', shell: 'bash', cmd: 'kubectl set image deployment/nginx-ingress-controller \\\n  controller=registry.k8s.io/ingress-nginx/controller:v1.9.4 \\\n  -n ingress-nginx' },
            { label: 'Verify rollout', shell: 'bash', cmd: 'kubectl rollout status deployment/nginx-ingress-controller -n ingress-nginx\nkubectl get pods -n ingress-nginx' },
            { label: 'Scale back up', shell: 'bash', cmd: 'kubectl scale deployment nginx-ingress-controller -n ingress-nginx --replicas=2' }
          ]
        },
        {
          phase: 'Phase 3 — Verify (3–4 hours)',
          steps: [
            'Confirm new nginx version is active',
            'Test all ingress routes are functioning',
            'Audit ingress logs for exploit attempts',
            'Re-scan to confirm remediation'
          ],
          commands: [
            { label: 'Verify nginx version in pod', shell: 'bash', cmd: 'kubectl exec -n ingress-nginx $(kubectl get pods -n ingress-nginx -o name | head -1) -- nginx -v' },
            { label: 'Check ingress logs for anomalies', shell: 'bash', cmd: 'kubectl logs -n ingress-nginx -l app.kubernetes.io/name=ingress-nginx --since=24h | grep -E "error|exploit|inject"' }
          ]
        }
      ],
      interim: [
        'Enable Cloudflare/CDN WAF in front of the ingress',
        'Restrict ingress to known IP ranges while patching',
        'Enable enhanced access logging on the ingress controller'
      ],
      rollback: [
        'kubectl rollout undo deployment/nginx-ingress-controller -n ingress-nginx',
        'Re-apply WAF rules as interim protection',
        'Revert Helm release: helm rollback ingress-nginx -n ingress-nginx'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-3400']
    },

    /* ── Kubernetes RBAC ── */
    'CVE-2024-2199': {
      title:    'Kubernetes RBAC Misconfiguration — Cluster-Admin Privilege Escalation',
      type:     'misconfiguration',
      priority: 'P1',
      sla:      '24 hours',
      overview: 'Default namespace service accounts have ClusterRoleBinding to cluster-admin. Any compromised pod in the default namespace can escalate to full cluster control.',
      phases: [
        {
          phase: 'Phase 1 — Audit current RBAC (0–1 hour)',
          steps: [
            'List all ClusterRoleBindings tied to default service accounts',
            'Identify all pods in the default namespace',
            'Determine blast radius of the misconfiguration'
          ],
          commands: [
            { label: 'List dangerous ClusterRoleBindings', shell: 'bash', cmd: 'kubectl get clusterrolebindings -o json | \\\n  jq \'.items[] | select(.subjects[]?.namespace == "default") | .metadata.name\'' },
            { label: 'List service accounts with cluster-admin', shell: 'bash', cmd: 'kubectl get clusterrolebindings -o json | \\\n  jq \'.items[] | select(.roleRef.name == "cluster-admin") | {name: .metadata.name, subjects: .subjects}\'' },
            { label: 'List all pods in default namespace', shell: 'bash', cmd: 'kubectl get pods -n default\nkubectl get serviceaccounts -n default' }
          ]
        },
        {
          phase: 'Phase 2 — Remove dangerous bindings (1–4 hours)',
          steps: [
            'Delete the overly-permissive ClusterRoleBinding',
            'Create least-privilege roles for service accounts that need access',
            'Apply new RoleBindings scoped to specific namespaces'
          ],
          commands: [
            { label: 'Remove cluster-admin binding from default SA', shell: 'bash', cmd: '# Replace <binding-name> with the name from Phase 1 audit\nkubectl delete clusterrolebinding <binding-name>' },
            { label: 'Create least-privilege role', shell: 'yaml', cmd: 'apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  namespace: default\n  name: limited-role\nrules:\n- apiGroups: [""]\n  resources: ["pods"]\n  verbs: ["get", "list"]' },
            { label: 'Apply the role', shell: 'bash', cmd: 'kubectl apply -f limited-role.yaml\nkubectl create rolebinding limited-binding \\\n  --role=limited-role \\\n  --serviceaccount=default:default \\\n  -n default' },
            { label: 'Verify permissions reduced', shell: 'bash', cmd: 'kubectl auth can-i create pods --as=system:serviceaccount:default:default\n# Should return "no"' }
          ]
        },
        {
          phase: 'Phase 3 — Harden & monitor (4–24 hours)',
          steps: [
            'Enable Kubernetes audit logging for RBAC changes',
            'Deploy OPA Gatekeeper or Kyverno for policy enforcement',
            'Set up alerts for privilege escalation attempts',
            'Re-scan to confirm remediation'
          ],
          commands: [
            { label: 'Install Kyverno (policy engine)', shell: 'bash', cmd: 'helm repo add kyverno https://kyverno.github.io/kyverno/\nhelm install kyverno kyverno/kyverno -n kyverno --create-namespace' },
            { label: 'Check audit log for privilege escalation', shell: 'bash', cmd: 'kubectl logs -n kube-system kube-apiserver-* | grep -i "forbidden\\|cluster-admin"' }
          ]
        }
      ],
      interim: [
        'Remove the default service account token auto-mount: automountServiceAccountToken: false',
        'Enable PodSecurityAdmission to restrict pod capabilities',
        'Monitor for kubectl exec on pods in the default namespace'
      ],
      rollback: [
        'If workloads break after removing the binding, temporarily re-add with a time limit',
        'Document which workloads actually need elevated permissions before removing',
        'Use kubectl auth can-i to verify each workload still functions'
      ],
      references: ['https://kubernetes.io/docs/reference/access-authn-authz/rbac/', 'https://nvd.nist.gov/vuln/detail/CVE-2024-2199']
    },

    /* ── JWT Debug Endpoint ── */
    'CVE-2024-1337': {
      title:    'Auth Service Debug Endpoint Leaks JWT Signing Keys',
      type:     'misconfiguration',
      priority: 'P0',
      sla:      '4 hours',
      overview: 'The /debug/tokens endpoint is enabled in production, exposing JWT signing keys and all active session tokens in plaintext. Anyone on the internal network can forge tokens for any user.',
      phases: [
        {
          phase: 'Phase 1 — Disable endpoint immediately (0–30 min)',
          steps: [
            'Disable the /debug/tokens endpoint via feature flag or config',
            'Restart the auth service to apply the change',
            'Verify the endpoint returns 404'
          ],
          commands: [
            { label: 'Disable debug endpoints (Node.js/Express example)', shell: 'javascript', cmd: "// In config/index.js\nif (process.env.NODE_ENV === 'production') {\n  app.disable('debug');\n  // Remove debug routes registration\n}" },
            { label: 'Disable via environment variable', shell: 'bash', cmd: 'kubectl set env deployment/auth-service ENABLE_DEBUG=false -n production\nkubectl rollout status deployment/auth-service -n production' },
            { label: 'Verify endpoint is disabled', shell: 'bash', cmd: 'curl -s -o /dev/null -w "%{http_code}" http://auth-service/debug/tokens\n# Should return 404 or 403' }
          ]
        },
        {
          phase: 'Phase 2 — Rotate all JWT signing keys (30 min – 2 hours)',
          steps: [
            'Generate new JWT signing keys',
            'Update the auth service configuration with new keys',
            'Invalidate all existing sessions (force re-login)',
            'Verify new keys are in use'
          ],
          commands: [
            { label: 'Generate new JWT secret', shell: 'bash', cmd: "# Generate a strong 256-bit secret\nopenssl rand -base64 64\n# Or use Node.js:\nnode -e \"console.log(require('crypto').randomBytes(64).toString('hex'))\"" },
            { label: 'Update secret in Kubernetes', shell: 'bash', cmd: 'kubectl create secret generic jwt-secret \\\n  --from-literal=JWT_SECRET="<new-secret>" \\\n  --dry-run=client -o yaml | kubectl apply -f -\n\nkubectl rollout restart deployment/auth-service' },
            { label: 'Force session invalidation', shell: 'bash', cmd: '# Clear all Redis sessions (if using Redis session store)\nredis-cli FLUSHDB\n# Or delete all sessions from your session table:\n# DELETE FROM sessions WHERE created_at < NOW();' }
          ]
        },
        {
          phase: 'Phase 3 — Audit & harden (2–24 hours)',
          steps: [
            'Audit all access logs for the debug endpoint',
            'Check if any forged tokens were used',
            'Implement debug route protection for future',
            'Re-scan to confirm remediation'
          ],
          commands: [
            { label: 'Audit access logs for the debug endpoint', shell: 'bash', cmd: 'kubectl logs deployment/auth-service --since=168h | grep "/debug"' },
            { label: 'Check for anomalous JWT usage', shell: 'bash', cmd: '# Look for tokens created at unusual times or from unusual IPs\njournalctl -u auth-service --since="7 days ago" | grep -i "token\\|jwt\\|login"' }
          ]
        }
      ],
      interim: [
        'Add IP allowlist to /debug/* routes immediately (internal admin IPs only)',
        'Enable auth middleware on debug routes as stopgap',
        'Alert on any access to /debug/* paths'
      ],
      rollback: [
        'If rotating JWT keys breaks other services: check for hardcoded JWT secrets in other repos',
        'Use a phased key rotation: support both old and new keys during transition window',
        'Roll back the auth service deployment if new config causes startup failures'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-1337', 'https://jwt.io/introduction']
    },

    /* ── Redis Unauthenticated ── */
    'CVE-2024-6789': {
      title:    'Redis Unauthenticated Command Execution',
      type:     'misconfiguration',
      priority: 'P1',
      sla:      '24 hours',
      overview: 'Redis instance is accessible without authentication. CONFIG SET can write files to arbitrary locations, enabling persistence and lateral movement. All session tokens are at risk.',
      phases: [
        {
          phase: 'Phase 1 — Enable authentication immediately (0–1 hour)',
          steps: [
            'Set a strong Redis password via CONFIG SET',
            'Update all application connections to use the password',
            'Bind Redis to 127.0.0.1 only (not 0.0.0.0)'
          ],
          commands: [
            { label: 'Set Redis password at runtime', shell: 'bash', cmd: 'redis-cli CONFIG SET requirepass "$(openssl rand -base64 32)"' },
            { label: 'Set password in redis.conf (persistent)', shell: 'bash', cmd: 'echo "requirepass $(openssl rand -base64 32)" >> /etc/redis/redis.conf\necho "bind 127.0.0.1" >> /etc/redis/redis.conf\nsudo systemctl restart redis' },
            { label: 'Update app connection string', shell: 'bash', cmd: 'kubectl set env deployment/your-app REDIS_URL="redis://:PASSWORD@redis-host:6379"\nkubectl rollout restart deployment/your-app' }
          ]
        },
        {
          phase: 'Phase 2 — Upgrade and harden (1–8 hours)',
          steps: [
            'Upgrade Redis to 7.2.4+',
            'Enable ACL (Access Control Lists) for fine-grained permissions',
            'Disable dangerous commands (CONFIG, DEBUG, SLAVEOF)',
            'Enable TLS for Redis connections'
          ],
          commands: [
            { label: 'Upgrade Redis (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update\nsudo apt-get install redis-server=7.2.4*\nredis-server --version' },
            { label: 'Disable dangerous commands in redis.conf', shell: 'bash', cmd: 'echo "rename-command CONFIG \"\"" >> /etc/redis/redis.conf\necho "rename-command DEBUG \"\"" >> /etc/redis/redis.conf\necho "rename-command SLAVEOF \"\"" >> /etc/redis/redis.conf' },
            { label: 'Check for unauthorized writes', shell: 'bash', cmd: 'redis-cli CONFIG GET dir\nredis-cli CONFIG GET dbfilename\n# Check if these have been tampered with' }
          ]
        }
      ],
      interim: [
        'Add firewall rule: only allow Redis port 6379 from application servers',
        'Rename CONFIG command to prevent file writes: rename-command CONFIG ""',
        'Enable Redis audit log'
      ],
      rollback: [
        'If password breaks app connections: check all services for REDIS_URL or REDIS_PASSWORD env vars',
        'Temporarily use requirepass "" to revert, then fix app connections',
        'Redis 7.x: use ACL SETUSER to create least-privilege app user'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-6789', 'https://redis.io/docs/management/security/']
    },

    /* ── Linux Kernel LPE ── */
    'CVE-2024-1086': {
      title:    'Linux Kernel Use-After-Free — Local Privilege Escalation',
      type:     'kernel',
      priority: 'P1',
      sla:      '3 days',
      overview: 'Use-after-free in nf_tables netfilter subsystem allows local users or escaped containers to escalate to root. Critical for multi-tenant Kubernetes worker nodes.',
      phases: [
        {
          phase: 'Phase 1 — Apply kernel patch (0–4 hours per node)',
          steps: [
            'Schedule a maintenance window for node reboots',
            'Update kernel on each worker node using rolling upgrade',
            'Reboot to apply the new kernel',
            'Verify the patched kernel is running'
          ],
          commands: [
            { label: 'Check current kernel version', shell: 'bash', cmd: 'uname -r\n# Must be >= 6.7.0 after patch' },
            { label: 'Update kernel (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update\nsudo apt-get install linux-image-generic\nsudo reboot' },
            { label: 'Update kernel (RHEL/CentOS)', shell: 'bash', cmd: 'sudo dnf update kernel\nsudo reboot' },
            { label: 'Verify patched kernel after reboot', shell: 'bash', cmd: 'uname -r\n# Should be 6.7.0 or higher' },
            { label: 'Drain K8s node before reboot', shell: 'bash', cmd: 'kubectl drain <node-name> --ignore-daemonsets --delete-emptydir-data\n# After reboot:\nkubectl uncordon <node-name>' }
          ]
        },
        {
          phase: 'Phase 2 — Container hardening (1–3 days)',
          steps: [
            'Apply seccomp profiles to restrict nf_tables syscalls',
            'Enable AppArmor or SELinux on worker nodes',
            'Use gVisor or Kata Containers for untrusted workloads'
          ],
          commands: [
            { label: 'Apply seccomp profile to pod', shell: 'yaml', cmd: 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: secure-pod\nspec:\n  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n  containers:\n  - name: app\n    image: myapp:latest' },
            { label: 'Block nf_tables via seccomp', shell: 'bash', cmd: '# Add to seccomp profile JSON:\n# { "names": ["nft_*"], "action": "SCMP_ACT_ERRNO" }' }
          ]
        }
      ],
      interim: [
        'Apply seccomp RuntimeDefault to all pods immediately',
        'Disable nf_tables kernel module: sudo modprobe -r nf_tables',
        'Use read-only root filesystems on pods to limit post-exploit persistence'
      ],
      rollback: [
        'If new kernel causes boot issues: select previous kernel in GRUB',
        'sudo grub-reboot "Previous Linux versions" && sudo reboot',
        'Keep previous kernel packages installed as fallback'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-1086', 'https://kernel.org/']
    },

    /* ── libwebp ── */
    'CVE-2023-4863': {
      title:    'Heap Buffer Overflow in libwebp — Image Processing RCE',
      type:     'library',
      priority: 'P1',
      sla:      '3 days',
      overview: 'Critical heap buffer overflow in libwebp affects the media service which accepts unauthenticated WebP image uploads from the public internet.',
      phases: [
        {
          phase: 'Phase 1 — Restrict upload surface (0–2 hours)',
          steps: [
            'Block WebP uploads at the WAF/CDN as immediate mitigation',
            'Add server-side WebP format rejection',
            'Enable file size and type limits on upload endpoint'
          ],
          commands: [
            { label: 'Add upload validation (Node.js/Multer)', shell: 'javascript', cmd: "const multer = require('multer');\nconst upload = multer({\n  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB\n  fileFilter: (req, file, cb) => {\n    // Block WebP until patched\n    if (file.mimetype === 'image/webp') {\n      return cb(new Error('WebP temporarily disabled'));\n    }\n    cb(null, true);\n  }\n});" },
            { label: 'Block WebP at nginx level', shell: 'nginx', cmd: '# In nginx.conf or ingress annotation\nlocation /api/upload {\n  # Block WebP content type\n  if ($content_type = "image/webp") {\n    return 415 "WebP temporarily unavailable";\n  }\n}' }
          ]
        },
        {
          phase: 'Phase 2 — Upgrade libwebp (2–24 hours)',
          steps: [
            'Upgrade libwebp to ≥ 1.3.2 on the media service host',
            'Rebuild any applications that bundle libwebp statically',
            'Update the Docker base image if it includes libwebp',
            'Redeploy the media service'
          ],
          commands: [
            { label: 'Upgrade libwebp (Ubuntu/Debian)', shell: 'bash', cmd: 'sudo apt-get update\nsudo apt-get install libwebp-dev libwebp7\ndpkg -l | grep libwebp' },
            { label: 'Check version', shell: 'bash', cmd: 'dpkg -l libwebp7\n# Should show 1.3.2 or higher' },
            { label: 'Update Dockerfile', shell: 'dockerfile', cmd: 'FROM ubuntu:22.04\nRUN apt-get update && apt-get install -y \\\n    libwebp-dev=1.3.2* \\\n    && rm -rf /var/lib/apt/lists/*' },
            { label: 'Rebuild and redeploy container', shell: 'bash', cmd: 'docker build -t media-service:patched .\nkubectl set image deployment/media-service \\\n  media-service=media-service:patched' }
          ]
        }
      ],
      interim: [
        'Block all WebP uploads at WAF/CDN level immediately',
        'Process images in an isolated sandbox container',
        'Add magic-byte validation to reject malformed WebP files'
      ],
      rollback: [
        'If libwebp upgrade breaks image processing: pin to 1.3.1 and re-apply WAF block',
        'Revert Docker image: kubectl rollout undo deployment/media-service',
        'Keep WAF WebP block active until new image is verified'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-4863', 'https://chromium.googlesource.com/webm/libwebp/+/refs/heads/main/CHANGELOG']
    },

    /* ── HTTP/2 Rapid Reset ── */
    'CVE-2023-44487': {
      title:    'HTTP/2 Rapid Reset — Distributed Denial of Service',
      type:     'dos',
      priority: 'P1',
      sla:      '3 days',
      overview: 'HTTP/2 stream reset flooding allows unauthenticated attackers to exhaust server resources and cause DoS on all public-facing HTTP/2 endpoints.',
      phases: [
        {
          phase: 'Phase 1 — Apply server limits (0–2 hours)',
          steps: [
            'Set max concurrent streams limit in nginx config',
            'Enable rate limiting on HTTP/2 connections',
            'Enable CDN/WAF DDoS protection'
          ],
          commands: [
            { label: 'Set HTTP/2 stream limits in nginx', shell: 'nginx', cmd: 'http {\n  # Limit HTTP/2 streams per connection\n  http2_max_concurrent_streams 128;\n  limit_conn_zone $binary_remote_addr zone=addr:10m;\n  limit_conn addr 100;\n  limit_req_zone $binary_remote_addr zone=one:10m rate=100r/s;\n}' },
            { label: 'Enable rate limiting on ingress (K8s annotation)', shell: 'yaml', cmd: 'metadata:\n  annotations:\n    nginx.ingress.kubernetes.io/limit-connections: "100"\n    nginx.ingress.kubernetes.io/limit-rps: "100"\n    nginx.ingress.kubernetes.io/limit-rpm: "2000"' }
          ]
        },
        {
          phase: 'Phase 2 — Upgrade nginx (2–48 hours)',
          steps: [
            'Upgrade nginx to ≥ 1.25.3 (or 1.24.0 with the patch backport)',
            'Upgrade Kubernetes ingress controller',
            'Verify the patch is applied'
          ],
          commands: [
            { label: 'Upgrade nginx (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update\nsudo apt-get install nginx=1.25.3*\nnginx -v' },
            { label: 'Upgrade ingress controller (Helm)', shell: 'bash', cmd: 'helm upgrade ingress-nginx ingress-nginx/ingress-nginx \\\n  --set controller.image.tag=v1.9.4 \\\n  -n ingress-nginx' },
            { label: 'Verify nginx version', shell: 'bash', cmd: 'nginx -v\n# nginx/1.25.3 or higher' }
          ]
        }
      ],
      interim: [
        'Enable Cloudflare or AWS Shield DDoS protection immediately',
        'Set http2_max_concurrent_streams 128 in nginx config',
        'Enable connection limiting: limit_conn addr 100'
      ],
      rollback: [
        'nginx: sudo apt-get install nginx=1.24.0* to revert',
        'K8s: kubectl rollout undo deployment/nginx-ingress-controller',
        'Re-apply rate limiting config as mitigation'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-44487', 'https://www.nginx.com/blog/http-2-rapid-reset-attack-impacting-f5-nginx-products/']
    },

    /* ── lodash prototype pollution ── */
    'CVE-2024-1234': {
      title:    'Node.js Prototype Pollution via lodash',
      type:     'library',
      priority: 'P2',
      sla:      '7 days',
      overview: 'Prototype pollution in lodash merge/set functions allows modification of Object.prototype, potentially enabling RCE or DoS in affected Node.js applications.',
      phases: [
        {
          phase: 'Phase 1 — Upgrade lodash (0–4 hours)',
          steps: [
            'Update lodash to ≥ 4.17.21 in all affected services',
            'Check for transitive lodash dependencies',
            'Rebuild and redeploy affected services'
          ],
          commands: [
            { label: 'Upgrade lodash (npm)', shell: 'bash', cmd: 'npm install lodash@4.17.21\nnpm audit fix\nnpm ls lodash' },
            { label: 'Upgrade lodash (yarn)', shell: 'bash', cmd: 'yarn upgrade lodash@4.17.21\nyarn audit\nyarn list lodash' },
            { label: 'Check for all lodash versions installed', shell: 'bash', cmd: "npm ls lodash 2>/dev/null | grep lodash\n# All should be 4.17.21" },
            { label: 'Fix transitive deps in package.json', shell: 'json', cmd: '"overrides": {\n  "lodash": ">=4.17.21"\n}\n// Or for yarn:\n"resolutions": {\n  "lodash": ">=4.17.21"\n}' }
          ]
        }
      ],
      interim: [
        'Freeze Object.prototype to prevent pollution: Object.freeze(Object.prototype)',
        'Use --frozen-intrinsics Node.js flag',
        'Add input validation to reject __proto__ and constructor keys'
      ],
      rollback: [
        'npm install lodash@4.17.19 to revert',
        'Run npm test after upgrade to check for breaking changes',
        'Check if any code uses lodash merge with user-controlled objects'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-1234', 'https://security.snyk.io/package/npm/lodash']
    },

    /* ── PostgreSQL Row Security ── */
    'CVE-2024-2256': {
      title:    'PostgreSQL Row Security Bypass — Multi-Tenant Data Leak',
      type:     'database',
      priority: 'P2',
      sla:      '7 days',
      overview: 'Row Security Policy bypass allows authenticated low-privilege database users to read rows they should not access. Affects multi-tenant customer data tables.',
      phases: [
        {
          phase: 'Phase 1 — Patch PostgreSQL (0–4 hours)',
          steps: [
            'Schedule a PostgreSQL maintenance window',
            'Upgrade PostgreSQL to ≥ 15.6',
            'Restart PostgreSQL service',
            'Verify the new version is running'
          ],
          commands: [
            { label: 'Upgrade PostgreSQL (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update\nsudo apt-get install postgresql-15=15.6*\nsudo systemctl restart postgresql\npsql --version' },
            { label: 'Check current version', shell: 'bash', cmd: "psql -U postgres -c 'SELECT version();'" },
            { label: 'Verify RLS policies are intact after upgrade', shell: 'bash', cmd: "psql -U postgres -d mydb -c '\\d+ your_tenant_table'\npsql -U postgres -d mydb -c 'SELECT * FROM pg_policies;'" }
          ]
        },
        {
          phase: 'Phase 2 — Audit and harden RLS (4–48 hours)',
          steps: [
            'Audit all Row Security Policies on sensitive tables',
            'Verify tenant isolation is working correctly',
            'Add BYPASSRLS check to confirm no unwanted users have bypass'
          ],
          commands: [
            { label: 'List all RLS policies', shell: 'sql', cmd: 'SELECT tablename, policyname, permissive, roles, cmd, qual\nFROM pg_policies\nORDER BY tablename;' },
            { label: 'Check who has BYPASSRLS privilege', shell: 'sql', cmd: 'SELECT rolname, rolbypassrls\nFROM pg_roles\nWHERE rolbypassrls = true;' },
            { label: 'Test tenant isolation', shell: 'sql', cmd: "SET ROLE low_privilege_user;\nSELECT count(*) FROM sensitive_table;\n-- Should only see rows for that tenant\nRESET ROLE;" }
          ]
        }
      ],
      interim: [
        'Add application-level WHERE tenant_id = current_user_id() to all queries',
        'Revoke direct table access from application users — use stored procedures',
        'Enable pg_audit extension to log all row-level access'
      ],
      rollback: [
        'If upgrade causes issues: pg_lsclusters to check cluster status',
        'Restore from pg_dump backup taken before upgrade',
        'sudo pg_dropcluster 15 main && sudo pg_upgradecluster 14 main to revert'
      ],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-2256', 'https://www.postgresql.org/docs/15/ddl-rowsecurity.html']
    },

    /* ── OpenSSL DoS ── */
    'CVE-2024-0229': {
      title:    'OpenSSL Out-of-Bounds Write — TLS Handshake Crash',
      type:     'library',
      priority: 'P2',
      sla:      '7 days',
      overview: 'Out-of-bounds write in OpenSSL TLS handshake handling can crash the nginx-ingress process, causing service disruption on the public ingress.',
      phases: [
        {
          phase: 'Phase 1 — Upgrade OpenSSL (0–4 hours)',
          steps: [
            'Upgrade OpenSSL to ≥ 3.0.13 on the ingress host',
            'Restart nginx to load the new library',
            'Verify the patched version is active'
          ],
          commands: [
            { label: 'Upgrade OpenSSL (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update\nsudo apt-get install openssl libssl-dev\nopenssl version\n# Should be 3.0.13 or higher' },
            { label: 'Check which processes use libssl', shell: 'bash', cmd: 'lsof | grep libssl\n# Restart any processes listed' },
            { label: 'Restart nginx', shell: 'bash', cmd: 'sudo systemctl restart nginx\nnginx -t && nginx -s reload' }
          ]
        }
      ],
      interim: [
        'Enable nginx upstream health checks to auto-restart on crash',
        'Set up monitoring alert for TLS handshake errors',
        'Use CDN TLS termination as a buffer layer'
      ],
      rollback: ['sudo apt-get install openssl=3.0.10 to revert', 'Rebuild nginx container with previous OpenSSL version'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-0229', 'https://www.openssl.org/news/secadv/20240109.txt']
    }
    ,

    'CVE-2024-4577': {
      title: 'PHP CGI Argument Injection — Unauthenticated RCE',
      type: 'rce', priority: 'P0', sla: '4 hours',
      overview: 'PHP CGI mode argument injection bypasses CVE-2012-1823 fix. Analytics dashboard runs PHP-FPM in CGI mode. Internet-facing, KEV-listed, EPSS 89.3%, no auth required.',
      phases: [
        { phase: 'Phase 1 — Disable CGI mode immediately (0-1 hour)',
          steps: [
            'Disable PHP CGI mode — switch to PHP-FPM immediately',
            'Block CGI exploit patterns at WAF (%ADd %ADn %ADe)',
            'Take analytics dashboard offline if migration takes time',
            'Alert security leadership — KEV-listed'
          ],
          commands: [
            { label: 'Check PHP SAPI mode', shell: 'bash', cmd: 'php -r "echo php_sapi_name();"' },
            { label: 'Switch to PHP-FPM (Ubuntu)', shell: 'bash', cmd: 'sudo a2dismod php8.1 && sudo apt-get install php8.1-fpm && sudo systemctl restart apache2' },
            { label: 'Upgrade PHP to patched version', shell: 'bash', cmd: 'sudo apt-get update && sudo apt-get install php8.1 && php -v' }
          ]
        },
        { phase: 'Phase 2 — Verify and monitor (1-4 hours)',
          steps: ['Confirm PHP version is 8.1.29+', 'Confirm CGI mode is fully disabled', 'Re-scan analytics dashboard'],
          commands: [
            { label: 'Verify PHP version', shell: 'bash', cmd: 'php -v  # Must be 8.1.29 or higher' }
          ]
        }
      ],
      interim: ['Block %ADd %ADn patterns at WAF immediately', 'Disable PHP CGI handler in web server config'],
      rollback: ['sudo apt-get install php8.1=8.1.12* to revert'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-4577', 'https://www.php.net/ChangeLog-8.php']
    },

    'CVE-2024-5678': {
      title: 'PostgreSQL Row Security Bypass — Customer PII Exposure',
      type: 'database', priority: 'P1', sla: '3 days',
      overview: 'PostgreSQL RLS bypass allows low-privilege users to read rows across tenant boundaries. User database stores all customer PII and payment history.',
      phases: [
        { phase: 'Phase 1 — Upgrade PostgreSQL (0-4 hours)',
          steps: [
            'Upgrade PostgreSQL to 15.6+',
            'Restart the database service',
            'Verify RLS policies intact after upgrade',
            'Audit for BYPASSRLS privileges'
          ],
          commands: [
            { label: 'Check current version', shell: 'sql', cmd: 'SELECT version();' },
            { label: 'List all RLS policies', shell: 'sql', cmd: 'SELECT tablename, policyname, cmd FROM pg_policies ORDER BY tablename;' },
            { label: 'Upgrade PostgreSQL (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update && sudo apt-get install postgresql-15=15.6* && sudo systemctl restart postgresql' },
            { label: 'Check BYPASSRLS privileges', shell: 'sql', cmd: 'SELECT rolname, rolbypassrls FROM pg_roles WHERE rolbypassrls = true;' }
          ]
        },
        { phase: 'Phase 2 — Harden access controls (4-48 hours)',
          steps: [
            'Revoke BYPASSRLS from any non-superuser roles',
            'Add application-level tenant isolation checks',
            'Test tenant isolation with a low-privilege test account'
          ],
          commands: [
            { label: 'Revoke BYPASSRLS', shell: 'sql', cmd: 'ALTER ROLE app_user NOBYPASSRLS;' },
            { label: 'Test tenant isolation', shell: 'sql', cmd: 'SET ROLE low_privilege_user; SELECT count(*) FROM customers; RESET ROLE;' }
          ]
        }
      ],
      interim: ['Add WHERE tenant_id checks to all application queries as stopgap'],
      rollback: ['Restore from pg_dump backup if upgrade fails'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-5678', 'https://www.postgresql.org/docs/15/ddl-rowsecurity.html']
    },

    'CVE-2023-6246': {
      title: 'glibc Heap Overflow — Local Privilege Escalation on Database Host',
      type: 'library', priority: 'P1', sla: '3 days',
      overview: 'Heap overflow in glibc allows local privilege escalation to root. On the user database host, any service account can escalate and bypass all PostgreSQL authentication. PoC available.',
      phases: [
        { phase: 'Phase 1 — Patch glibc (0-4 hours)',
          steps: [
            'Upgrade glibc to 2.37+',
            'Reboot the host to reload the new glibc',
            'Verify patched version'
          ],
          commands: [
            { label: 'Check current glibc version', shell: 'bash', cmd: 'ldd --version' },
            { label: 'Upgrade glibc (Ubuntu/Debian)', shell: 'bash', cmd: 'sudo apt-get update && sudo apt-get install libc6 libc6-dev' },
            { label: 'Reboot host', shell: 'bash', cmd: 'sudo reboot' },
            { label: 'Verify after reboot', shell: 'bash', cmd: 'ldd --version  # Must show 2.37 or higher' }
          ]
        }
      ],
      interim: ['Restrict local shell access to database hosts to named admin accounts only'],
      rollback: ['sudo apt-get install libc6=2.35* to revert, then reboot'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-6246']
    },

    'CVE-2024-0817': {
      title: 'SSRF in File Storage Presign Endpoint — AWS IAM Credential Theft',
      type: 'misconfiguration', priority: 'P1', sla: '3 days',
      overview: 'File storage presign URL endpoint does not validate target URL. Authenticated users can reach 169.254.169.254 and steal IAM role credentials.',
      phases: [
        { phase: 'Phase 1 — Block SSRF immediately (0-2 hours)',
          steps: [
            'Block outbound HTTP to 169.254.169.254 at OS firewall',
            'Add URL allowlist to presign endpoint — only permit your S3 domain',
            'Rotate IAM role credentials if exploitation cannot be ruled out',
            'Audit presign endpoint logs for suspicious URLs'
          ],
          commands: [
            { label: 'Block metadata IP (iptables)', shell: 'bash', cmd: 'sudo iptables -A OUTPUT -d 169.254.169.254 -j DROP' },
            { label: 'Rotate AWS key', shell: 'bash', cmd: 'aws iam create-access-key --user-name service-account' }
          ]
        },
        { phase: 'Phase 2 — Enable IMDSv2 and upgrade (2-48 hours)',
          steps: [
            'Enable IMDSv2 on all EC2 instances',
            'Upgrade minio-client to 7.1.4+',
            'Restrict IAM role to minimum required permissions'
          ],
          commands: [
            { label: 'Enable IMDSv2 (AWS CLI)', shell: 'bash', cmd: 'aws ec2 modify-instance-metadata-options --instance-id i-xxxx --http-tokens required' },
            { label: 'Upgrade minio-client', shell: 'bash', cmd: 'npm install minio@latest' }
          ]
        }
      ],
      interim: ['Block 169.254.169.254 at OS firewall immediately'],
      rollback: ['Remove iptables rule if it causes issues', 'Revert minio-client if API breaks'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-0817']
    },

    'CVE-2024-9999': {
      title: 'Hardcoded AWS Credentials in Jenkins Build Logs',
      type: 'misconfiguration', priority: 'P1', sla: '3 days',
      overview: 'Jenkins build logs expose AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY. 4 builds contain leaked secrets dating back 6 months. SOC2 CC7.1 failure.',
      phases: [
        { phase: 'Phase 1 — Rotate credentials immediately (0-1 hour)',
          steps: [
            'Rotate exposed AWS access keys immediately via IAM console',
            'Invalidate old keys — do not wait',
            'Audit CloudTrail for API calls with the exposed keys in past 6 months',
            'Notify security team of potential data exposure window'
          ],
          commands: [
            { label: 'Rotate AWS key', shell: 'bash', cmd: 'aws iam create-access-key --user-name jenkins-deploy && aws iam delete-access-key --access-key-id OLD_KEY_ID --user-name jenkins-deploy' },
            { label: 'Check CloudTrail', shell: 'bash', cmd: 'aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=jenkins-deploy --start-time 2024-09-01' }
          ]
        },
        { phase: 'Phase 2 — Fix Jenkins configuration (1-48 hours)',
          steps: [
            'Replace hardcoded credentials with Jenkins Credentials Store',
            'Use IAM Instance Role for EC2-hosted Jenkins',
            'Upgrade Jenkins to 2.414.3+',
            'Delete or archive the affected build logs'
          ],
          commands: [
            { label: 'Use credentials in Jenkinsfile', shell: 'groovy', cmd: "withCredentials([[credentialsId: 'aws-prod', accessKeyVariable: 'AWS_ACCESS_KEY_ID', secretKeyVariable: 'AWS_SECRET_ACCESS_KEY']]) { sh 'aws s3 sync ...' }" }
          ]
        }
      ],
      interim: ['Rotate AWS keys NOW before anything else'],
      rollback: ['If new key breaks deployments: check all Jenkins credential stores'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-9999', 'https://plugins.jenkins.io/credentials-binding/']
    },

    'CVE-2023-32697': {
      title: 'SQLite FTS5 Integer Overflow — Heap Corruption via Queries',
      type: 'library', priority: 'P2', sla: '7 days',
      overview: 'Integer overflow in SQLite FTS5 full-text search triggered by crafted queries causes heap corruption. Analytics dashboard (internet-facing) exposes query interfaces.',
      phases: [
        { phase: 'Phase 1 — Upgrade SQLite (0-4 hours)',
          steps: [
            'Upgrade sqlite3 to 3.45.0+',
            'Rebuild apps that statically link SQLite',
            'Restart affected services'
          ],
          commands: [
            { label: 'Upgrade sqlite3 (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update && sudo apt-get install sqlite3 libsqlite3-dev && sqlite3 --version' },
            { label: 'Upgrade Node.js sqlite', shell: 'bash', cmd: 'npm install better-sqlite3@latest' }
          ]
        }
      ],
      interim: ['Add input validation — reject FTS5 queries from untrusted sources'],
      rollback: ['sudo apt-get install sqlite3=3.39.4* to revert'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-32697', 'https://www.sqlite.org/changes.html']
    },

    'CVE-2023-2253': {
      title: 'Harbor Container Registry Path Traversal — Internal Image Overwrite',
      type: 'misconfiguration', priority: 'P3', sla: 'Monitor',
      overview: 'Path traversal in Harbor allows authenticated users to overwrite container images across projects. Internal dev server only — auth required, no internet exposure. Low risk.',
      phases: [
        { phase: 'Phase 1 — Upgrade Harbor in next maintenance window',
          steps: [
            'Upgrade Harbor to 2.8.2+',
            'Review artifact access logs for suspicious path patterns',
            'Verify critical container image hashes have not changed'
          ],
          commands: [
            { label: 'Upgrade Harbor (Helm)', shell: 'bash', cmd: 'helm upgrade harbor harbor/harbor --version 1.12.2 -n harbor' },
            { label: 'Verify image integrity', shell: 'bash', cmd: 'docker trust inspect --pretty your-registry/image:tag' }
          ]
        }
      ],
      interim: ['Restrict Harbor access to known developer IPs only'],
      rollback: ['helm rollback harbor -n harbor'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-2253']
    },

    'CVE-2024-2256': {
      title: 'Prometheus Metrics Unauthenticated — Internal Service Topology Exposed',
      type: 'misconfiguration', priority: 'P3', sla: 'Monitor',
      overview: 'Prometheus /metrics endpoint exposed without authentication. Not directly exploitable — reconnaissance risk on internal network.',
      phases: [
        { phase: 'Phase 1 — Add authentication (schedule this week)',
          steps: [
            'Enable basic auth or IP allowlist on Prometheus /metrics',
            'Restrict /metrics to monitoring-internal subnet only',
            'Upgrade Prometheus to 2.47.0+'
          ],
          commands: [
            { label: 'Restrict via nginx proxy', shell: 'nginx', cmd: 'location /metrics { allow 10.0.7.0/24; deny all; }' },
            { label: 'Upgrade Prometheus (Helm)', shell: 'bash', cmd: 'helm upgrade prometheus prometheus-community/prometheus --set server.image.tag=v2.47.0 -n monitoring' }
          ]
        }
      ],
      interim: ['Add IP allowlist at firewall for port 9090 — monitoring subnet only'],
      rollback: ['Remove auth config from prometheus.yml if it breaks scraping'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-2256']
    },

    'CVE-2023-5363': {
      title: 'OpenSSL X.509 Weak Cipher — Legacy CRM (Lowest risk in report)',
      type: 'library', priority: 'P3', sla: 'Monitor',
      overview: 'OpenSSL vulnerability on internal legacy CRM. Internal-only, deprecated, auth-required, 3 users. Lowest risk score in this report — demonstrates the full risk spectrum.',
      phases: [
        { phase: 'Phase 1 — Patch in next maintenance window',
          steps: [
            'Upgrade OpenSSL to 1.1.1w or migrate to 3.x',
            'Restart all services using OpenSSL',
            'Consider decommissioning the legacy CRM entirely'
          ],
          commands: [
            { label: 'Upgrade OpenSSL (Ubuntu)', shell: 'bash', cmd: 'sudo apt-get update && sudo apt-get install openssl libssl-dev && openssl version' }
          ]
        }
      ],
      interim: ['Low priority — schedule for next maintenance window'],
      rollback: ['sudo apt-get install openssl=1.1.1t*'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-5363']
    },

    'CVE-2023-44488': {
      title: 'HTTP/2 Reset — Legacy CRM (USP Demo: CVSS 7.5, Risk 52 vs 100)',
      type: 'dos', priority: 'P3', sla: 'Monitor',
      overview: 'Same HTTP/2 reset class as CVE-2023-44487 (payment gateway, Risk 100) but internal legacy CRM. CVSS 7.5 identical — Zenthra scores 52/100 here because: internal, auth required, low criticality, no KEV. Core USP demo pair.',
      phases: [
        { phase: 'Phase 1 — Patch nginx in next cycle',
          steps: [
            'Upgrade nginx to 1.24.1+',
            'Schedule for next maintenance window — no urgency',
            'Apply rate limiting as a precaution'
          ],
          commands: [
            { label: 'Upgrade nginx', shell: 'bash', cmd: 'sudo apt-get update && sudo apt-get install nginx && nginx -v' },
            { label: 'Rate limiting config', shell: 'nginx', cmd: 'http2_max_concurrent_streams 128; limit_conn_zone $binary_remote_addr zone=addr:10m; limit_conn addr 50;' }
          ]
        }
      ],
      interim: ['Apply rate limiting as precaution', 'Compare with CVE-2023-44487 to show USP: same CVSS, very different business risk'],
      rollback: ['sudo apt-get install nginx=1.22.0*'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-44487']
    }
  };

  /* ════════════════════════════════════════
     GENERIC TEMPLATES
     Used as fallback when no exact playbook
  ════════════════════════════════════════ */
  var TEMPLATES = {
    rce: {
      label: 'Remote Code Execution', icon: '🔴',
      phases: [
        { phase: 'Phase 1 — Contain', steps: ['Isolate affected host from production traffic','Deploy WAF rule blocking exploit payload','Alert security team'] },
        { phase: 'Phase 2 — Patch',   steps: ['Apply vendor patch or upgrade to fixed version','Restart affected service','Verify patch is active'] },
        { phase: 'Phase 3 — Verify',  steps: ['Confirm fix with re-scan','Review access logs for exploitation signs','Document and close ticket'] }
      ]
    },
    misconfiguration: {
      label: 'Misconfiguration', icon: '⚙️',
      phases: [
        { phase: 'Phase 1 — Mitigate', steps: ['Apply configuration fix','Restart service','Verify configuration is applied'] },
        { phase: 'Phase 2 — Harden',   steps: ['Review all related configuration settings','Apply least-privilege principle','Enable monitoring/alerting'] }
      ]
    },
    library: {
      label: 'Vulnerable Library', icon: '📦',
      phases: [
        { phase: 'Phase 1 — Upgrade', steps: ['Upgrade the vulnerable package to fixed version','Check for transitive dependencies','Rebuild and redeploy'] },
        { phase: 'Phase 2 — Verify',  steps: ['Confirm fixed version is running','Run application tests','Re-scan to confirm'] }
      ]
    },
    dos: {
      label: 'Denial of Service', icon: '⚡',
      phases: [
        { phase: 'Phase 1 — Rate limit', steps: ['Apply rate limiting to affected endpoint','Enable DDoS protection at CDN/WAF','Monitor traffic patterns'] },
        { phase: 'Phase 2 — Patch',      steps: ['Upgrade to fixed version','Test under load','Verify fix'] }
      ]
    },
    kernel: {
      label: 'Kernel Vulnerability', icon: '🐧',
      phases: [
        { phase: 'Phase 1 — Apply seccomp', steps: ['Apply seccomp profiles as interim mitigation','Disable affected kernel module if possible'] },
        { phase: 'Phase 2 — Patch kernel',  steps: ['Schedule maintenance window','Apply kernel update','Reboot host to activate new kernel','Verify new kernel version'] }
      ]
    },
    database: {
      label: 'Database Vulnerability', icon: '🗄️',
      phases: [
        { phase: 'Phase 1 — Patch DB', steps: ['Schedule maintenance window','Upgrade database to fixed version','Restart database service'] },
        { phase: 'Phase 2 — Audit',    steps: ['Verify fix with version check','Audit access logs','Test application connectivity'] }
      ]
    }
  };

  /* ════════════════════════════════════
     FIX COMMANDS DATABASE
     Quick single-line fix per package
  ════════════════════════════════════ */
  var FIX_COMMANDS = {
    'xz-utils':            { manager:'apt',    cmd:'sudo apt-get install xz-utils=5.4.1-0.2',             verify:'xz --version' },
    'nginx':               { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install nginx',   verify:'nginx -v' },
    'log4j-core':          { manager:'maven',  cmd:'mvn versions:use-latest-releases -Dincludes=org.apache.logging.log4j',  verify:'mvn dependency:tree | grep log4j' },
    'spring-core':         { manager:'maven',  cmd:'mvn versions:use-latest-releases -Dincludes=org.springframework',       verify:'mvn dependency:tree | grep spring-core' },
    'kubernetes':          { manager:'helm',   cmd:'helm upgrade ingress-nginx ingress-nginx/ingress-nginx --set controller.image.tag=v1.9.4 -n ingress-nginx', verify:'kubectl version' },
    'libwebp':             { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install libwebp-dev libwebp7',       verify:'dpkg -l | grep libwebp' },
    'linux-image':         { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install linux-image-generic && sudo reboot', verify:'uname -r' },
    'libc6':               { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install libc6',                     verify:'dpkg -l | grep libc6' },
    'redis':               { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install redis-server',              verify:'redis-server --version' },
    'openssl':             { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install openssl',                   verify:'openssl version' },
    'sqlite3':             { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install libsqlite3-dev',             verify:'sqlite3 --version' },
    'postgresql':          { manager:'apt',    cmd:'sudo apt-get update && sudo apt-get install postgresql-15',             verify:"psql --version" },
    'harbor':              { manager:'helm',   cmd:'helm upgrade harbor harbor/harbor --set expose.type=ingress -n harbor', verify:'harbor --version' },
    'lodash':              { manager:'npm',    cmd:'npm install lodash@4.17.21',                                             verify:'npm ls lodash' },
    'github-actions-runner':{ manager:'bash',  cmd:'# Update via GitHub Actions runner auto-update or update-runnergroup', verify:'./config.sh --version' },
    'auth-service':        { manager:'kubectl',cmd:'kubectl set env deployment/auth-service ENABLE_DEBUG=false && kubectl rollout restart deployment/auth-service', verify:'kubectl rollout status deployment/auth-service' },
    'reporting-service':   { manager:'kubectl',cmd:'kubectl rollout restart deployment/reporting-service',                  verify:'kubectl rollout status deployment/reporting-service' },
    'admin-app':           { manager:'kubectl',cmd:'kubectl set image deployment/admin-app admin-app=admin-app:3.2.1',      verify:'kubectl rollout status deployment/admin-app' }
  };

  /* ════════════════════════════════════
     PUBLIC API
  ════════════════════════════════════ */

  function getPlaybook(cveId) {
    return PLAYBOOKS[cveId.toUpperCase()] || null;
  }

  function getTemplate(type) {
    return TEMPLATES[type] || TEMPLATES['library'];
  }

  function getFixCommand(packageName) {
    return FIX_COMMANDS[packageName] || null;
  }

  function getPlaybookForVuln(vuln) {
    var pb = getPlaybook(vuln.id);
    if (pb) return pb;
    // Build from template
    var pkg  = vuln.affected_packages && vuln.affected_packages[0];
    var type = guessType(vuln);
    var tmpl = getTemplate(type);
    var fixCmd = pkg ? getFixCommand(pkg.name) : null;
    return {
      title:    vuln.title,
      type:     type,
      priority: vuln.slaClass === 'sla-24' ? 'P0' : vuln.slaClass === 'sla-3d' ? 'P1' : 'P2',
      sla:      vuln.sla,
      overview: vuln.description || 'See CVE details for full description.',
      generated: true,
      phases:   tmpl.phases.map(function(p) {
        var ph = { phase: p.phase, steps: p.steps.slice(), commands: [] };
        if (fixCmd && p.phase.indexOf('Patch') !== -1 || p.phase.indexOf('Upgrade') !== -1) {
          ph.commands.push({ label: 'Fix command (' + fixCmd.manager + ')', shell: 'bash', cmd: fixCmd.cmd });
          ph.commands.push({ label: 'Verify fix', shell: 'bash', cmd: fixCmd.verify });
        }
        return ph;
      }),
      interim:    ['Refer to vendor advisory for interim workarounds'],
      rollback:   pkg ? ['Downgrade ' + pkg.name + ' to ' + pkg.installed_version + ' if issues arise'] : ['Revert to previous version'],
      references: vuln.id ? ['https://nvd.nist.gov/vuln/detail/' + vuln.id] : []
    };
  }

  function guessType(vuln) {
    var title = (vuln.title || '').toLowerCase();
    var desc  = (vuln.description || '').toLowerCase();
    var text  = title + ' ' + desc;
    if (text.match(/rce|remote code|command inject|code exec/)) return 'rce';
    if (text.match(/misconfigur|rbac|privilege|escalat|debug|default/)) return 'misconfiguration';
    if (text.match(/kernel|nf_tables|netfilter/)) return 'kernel';
    if (text.match(/database|postgres|mysql|sqlite|redis/)) return 'database';
    if (text.match(/denial|dos|ddos|flood|reset/)) return 'dos';
    return 'library';
  }

  function getAllPlaybooks(vulns) {
    return (vulns || []).map(function(v) {
      return { vuln: v, playbook: getPlaybookForVuln(v) };
    });
  }

  return {
    getPlaybook:         getPlaybook,
    getPlaybookForVuln:  getPlaybookForVuln,
    getFixCommand:       getFixCommand,
    getAllPlaybooks:      getAllPlaybooks,
    PLAYBOOKS:           PLAYBOOKS,
    FIX_COMMANDS:        FIX_COMMANDS
  };
})();
