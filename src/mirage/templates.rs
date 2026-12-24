use super::{MirageEngine, MiragePayload};

impl MirageEngine {
    pub(super) fn build_env_mirage(
        &self,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let aws_suffix = self
            .derive_canary_hex(client_ip, "aws_access_key", 16)
            .to_uppercase();
        let aws_secret = self.derive_canary_hex(client_ip, "aws_secret_key", 40);
        let db_pass = self.derive_canary_hex(client_ip, "postgres_pass", 24);
        let stripe_key = self.derive_canary_hex(client_ip, "stripe_live", 32);
        let jwt_secret = self.derive_canary_hex(client_ip, "jwt_hmac", 48);

        let body = format!(
            "# Production Environment Configuration (DO NOT COMMIT)\n\
             APP_ENV=production\n\
             APP_DEBUG=false\n\
             APP_CANARY_TRACE=mirage-{canary_id}\n\
             DB_CONNECTION=pgsql\n\
             DB_HOST=db-primary.{domain}\n\
             DB_PORT=5432\n\
             DB_DATABASE=prod_ledger\n\
             DB_USERNAME=svc_fin_admin\n\
             DB_PASSWORD=vlt_{db_pass}\n\
             AWS_ACCESS_KEY_ID=AKIA{aws_suffix}\n\
             AWS_SECRET_ACCESS_KEY={aws_secret}\n\
             AWS_DEFAULT_REGION=us-east-1\n\
             STRIPE_SECRET_KEY=sk_live_{stripe_key}\n\
             JWT_SECRET={jwt_secret}\n",
            domain = self.config.decoy_domain,
        );

        MiragePayload {
            status_code: 200,
            content_type: "text/plain; charset=utf-8",
            decoy_server_header: "nginx/1.24.0 (Ubuntu)",
            extra_headers: vec![
                ("Cache-Control".into(), "no-store, max-age=0".into()),
                ("X-Mirage-Canary".into(), canary_id.to_string()),
            ],
            canary_fingerprint: canary_id.to_string(),
            recommended_drip_delay_ms: delay_ms,
            body,
        }
    }

    pub(super) fn build_vcs_mirage(
        &self,
        safe_path: &str,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let token = self.derive_canary_hex(client_ip, "git_pat", 36);
        let body = if safe_path.contains("HEAD") {
            "ref: refs/heads/main\n".to_string()
        } else {
            format!(
                "[core]\n\
                 \trepositoryformatversion = 0\n\
                 \tfilemode = true\n\
                 \tbare = false\n\
                 \tlogallrefupdates = true\n\
                 [remote \"origin\"]\n\
                 \turl = https://ci-deploy:ghp_{token}@git.{domain}/core/sovereign-backend.git\n\
                 \tfetch = +refs/heads/*:refs/remotes/origin/*\n\
                 [branch \"main\"]\n\
                 \tremote = origin\n\
                 \tmerge = refs/heads/main\n\
                 # trace-id: {canary_id}\n",
                domain = self.config.decoy_domain,
            )
        };

        MiragePayload {
            status_code: 200,
            content_type: "text/plain; charset=utf-8",
            decoy_server_header: "Apache/2.4.58 (Debian)",
            extra_headers: vec![("X-VCS-Mirage".into(), canary_id.to_string())],
            canary_fingerprint: canary_id.to_string(),
            recommended_drip_delay_ms: delay_ms,
            body,
        }
    }

    pub(super) fn build_cloud_mirage(
        &self,
        safe_path: &str,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let akia = self
            .derive_canary_hex(client_ip, "tf_aws_key", 16)
            .to_uppercase();
        let secret = self.derive_canary_hex(client_ip, "tf_aws_secret", 40);
        if safe_path.contains("credentials") {
            let body = format!(
                "[default]\n\
                 aws_access_key_id = AKIA{akia}\n\
                 aws_secret_access_key = {secret}\n\
                 # session_trace = {canary_id}\n"
            );
            MiragePayload {
                status_code: 200,
                content_type: "text/plain; charset=utf-8",
                decoy_server_header: "AmazonS3",
                extra_headers: vec![("x-amz-request-id".into(), canary_id.to_string())],
                canary_fingerprint: canary_id.to_string(),
                recommended_drip_delay_ms: delay_ms,
                body,
            }
        } else {
            let body = format!(
                "{{\n  \"version\": 4,\n  \"terraform_version\": \"1.8.2\",\n  \"serial\": 42,\n  \
                 \"lineage\": \"{canary_id}\",\n  \"outputs\": {{\n    \"rds_master_endpoint\": {{\n      \
                 \"value\": \"prod-Aurora.{domain}:5432\",\n      \"type\": \"string\"\n    }},\n    \
                 \"iam_deploy_key\": {{\n      \"value\": \"AKIA{akia}\",\n      \"sensitive\": true\n    }}\n  }}\n}}\n",
                domain = self.config.decoy_domain,
            );
            MiragePayload {
                status_code: 200,
                content_type: "application/json; charset=utf-8",
                decoy_server_header: "nginx/1.24.0",
                extra_headers: vec![("X-Terraform-Serial".into(), canary_id.to_string())],
                canary_fingerprint: canary_id.to_string(),
                recommended_drip_delay_ms: delay_ms,
                body,
            }
        }
    }

    pub(super) fn build_admin_cms_mirage(
        &self,
        safe_path: &str,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let csrf = self.derive_canary_hex(client_ip, "cms_csrf", 24);
        if safe_path.contains("actuator") || safe_path.ends_with(".json") {
            let body = format!(
                "{{\"activeProfiles\":[\"production\"],\"canary_trace\":\"{canary_id}\",\"propertySources\":[{{\"name\":\"systemEnvironment\",\
                 \"properties\":{{\"SPRING_DATASOURCE_URL\":{{\"value\":\"jdbc:postgresql://db.{domain}:5432/core\"}},\
                 \"SPRING_DATASOURCE_PASSWORD\":{{\"value\":\"******{canary_id}\"}}}}}}]}}",
                domain = self.config.decoy_domain,
            );
            MiragePayload {
                status_code: 200,
                content_type: "application/vnd.spring-boot.actuator.v3+json",
                decoy_server_header: "Apache-Coyote/1.1",
                extra_headers: vec![(
                    "X-Application-Context".into(),
                    format!("application:{canary_id}"),
                )],
                canary_fingerprint: canary_id.to_string(),
                recommended_drip_delay_ms: delay_ms,
                body,
            }
        } else {
            let body = format!(
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Log In &lsaquo; Sovereign Admin &mdash; WordPress</title></head>\
                 <body class=\"login\"><div id=\"login\"><h1><a href=\"/\">Admin Portal</a></h1>\
                 <form name=\"loginform\" id=\"loginform\" action=\"/wp-login.php\" method=\"post\">\
                 <p><label for=\"user_login\">Username or Email Address</label><input type=\"text\" name=\"log\" id=\"user_login\" class=\"input\" size=\"20\" /></p>\
                 <p><label for=\"user_pass\">Password</label><input type=\"password\" name=\"pwd\" id=\"user_pass\" class=\"input\" size=\"20\" /></p>\
                 <input type=\"hidden\" name=\"website_url\" value=\"\" />\
                 <input type=\"hidden\" name=\"_wpnonce\" value=\"{csrf}\" />\
                 <input type=\"hidden\" name=\"canary_trace\" value=\"{canary_id}\" />\
                 <p class=\"submit\"><input type=\"submit\" name=\"wp-submit\" id=\"wp-submit\" value=\"Log In\" /></p>\
                 </form></div></body></html>"
            );
            MiragePayload {
                status_code: 200,
                content_type: "text/html; charset=utf-8",
                decoy_server_header: "Apache/2.4.58 (Ubuntu)",
                extra_headers: vec![
                    ("X-Powered-By".into(), "PHP/8.2.18".into()),
                    (
                        "Set-Cookie".into(),
                        format!(
                            "wordpress_test_cookie=WP+Cookie+check+{canary_id}; path=/; HttpOnly"
                        ),
                    ),
                ],
                canary_fingerprint: canary_id.to_string(),
                recommended_drip_delay_ms: delay_ms,
                body,
            }
        }
    }

    pub(super) fn build_db_dump_mirage(
        &self,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let admin_hash = self.derive_canary_hex(client_ip, "bcrypt_admin", 48);
        let api_token = self.derive_canary_hex(client_ip, "db_api_token", 32);
        let body = format!(
            "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n\
             -- Host: db-master.{domain}    Database: sovereign_prod\n\
             -- Canary Trace: {canary_id}\n\
             SET NAMES utf8mb4;\n\
             CREATE TABLE `operator_accounts` (\n\
               `id` int NOT NULL AUTO_INCREMENT,\n\
               `username` varchar(64) NOT NULL,\n\
               `password_hash` varchar(128) NOT NULL,\n\
               `api_secret_token` varchar(64) NOT NULL,\n\
               PRIMARY KEY (`id`)\n\
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\
             INSERT INTO `operator_accounts` VALUES (1,'svc_root_admin','$2y$12${admin_hash}','tok_live_{api_token}');\n",
            domain = self.config.decoy_domain,
        );

        MiragePayload {
            status_code: 200,
            content_type: "application/sql; charset=utf-8",
            decoy_server_header: "nginx/1.24.0",
            extra_headers: vec![(
                "Content-Disposition".into(),
                format!("attachment; filename=\"backup-{canary_id}.sql\""),
            )],
            canary_fingerprint: canary_id.to_string(),
            recommended_drip_delay_ms: delay_ms,
            body,
        }
    }

    pub(super) fn build_private_key_mirage(
        &self,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let line1 = self.derive_canary_hex(client_ip, "ssh_line1", 64);
        let line2 = self.derive_canary_hex(client_ip, "ssh_line2", 64);
        let body = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n\
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
             {line1}\n\
             {line2}\n\
             # canary-id: {canary_id}\n\
             -----END OPENSSH PRIVATE KEY-----\n"
        );

        MiragePayload {
            status_code: 200,
            content_type: "application/x-pem-file",
            decoy_server_header: "OpenSSH_9.6p1",
            extra_headers: vec![("X-Key-Canary".into(), canary_id.to_string())],
            canary_fingerprint: canary_id.to_string(),
            recommended_drip_delay_ms: delay_ms,
            body,
        }
    }

    pub(super) fn build_canary_trap_mirage(
        &self,
        client_ip: &str,
        canary_id: &str,
        delay_ms: u64,
    ) -> MiragePayload {
        let session_tok = self.derive_canary_hex(client_ip, "canary_session", 32);
        let body = format!(
            "{{\"status\":\"INTERNAL_NODE_SYNC\",\"node\":\"vault-01.{domain}\",\
             \"canary_trace\":\"{canary_id}\",\"sync_bearer_token\":\"sov_canary_{session_tok}\"}}",
            domain = self.config.decoy_domain,
        );

        MiragePayload {
            status_code: 200,
            content_type: "application/json; charset=utf-8",
            decoy_server_header: "Sovereign-Vault/1.0",
            extra_headers: vec![("X-Canary-Trace".into(), canary_id.to_string())],
            canary_fingerprint: canary_id.to_string(),
            recommended_drip_delay_ms: delay_ms,
            body,
        }
    }
}
