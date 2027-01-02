//! Share-link generator and universal subscription builder (Base64, Plain,
//! ClashMeta/Mihomo YAML, and strict `sing-box` 1.11+ JSON) with HWID device binding.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use crate::inbound::shadowsocks::derive_user_ss2022_psk;
use crate::model::{InboundConfig, Protocol, Security, ServerState, Transport, UserRecord};

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

pub fn resolve_public_host(state: &ServerState, request_host: &str) -> String {
    if !state.panel.public_host.trim().is_empty() {
        return state.panel.public_host.trim().to_string();
    }
    let clean = request_host
        .split(':')
        .next()
        .unwrap_or("127.0.0.1")
        .trim();
    if clean.is_empty() {
        "127.0.0.1".to_string()
    } else {
        clean.to_string()
    }
}

/// Generate a standard client share link (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`)
/// for a specific inbound & user credential (`active_uuid` may be a per-device HWID UUID).
pub fn build_share_link(
    inb: &InboundConfig,
    user: &UserRecord,
    active_uuid: &str,
    host: &str,
) -> Option<String> {
    let remark = format!("{}-{}", inb.tag, user.username);
    let enc_remark = url_encode(&remark);

    match inb.protocol {
        Protocol::Vless => {
            let mut params: Vec<(String, String)> = vec![
                ("encryption".into(), "none".into()),
                ("type".into(), inb.transport.as_str().into()),
            ];
            match inb.security {
                Security::None => params.push(("security".into(), "none".into())),
                Security::Tls => {
                    params.push(("security".into(), "tls".into()));
                    if !inb.tls.sni.is_empty() {
                        params.push(("sni".into(), inb.tls.sni.clone()));
                    }
                    if inb.tls.cert_path.is_empty() {
                        params.push(("allowInsecure".into(), "1".into()));
                    }
                }
                Security::Reality => {
                    let fp = if inb.reality.fingerprint.trim().is_empty() {
                        "chrome"
                    } else {
                        inb.reality.fingerprint.trim()
                    };
                    params.push(("security".into(), "reality".into()));
                    params.push(("fp".into(), fp.into()));
                    if !inb.reality.public_key.is_empty() {
                        params.push(("pbk".into(), inb.reality.public_key.clone()));
                    }
                    if let Some(sid) = inb.reality.short_ids.first() {
                        if !sid.is_empty() {
                            params.push(("sid".into(), sid.clone()));
                        }
                    }
                    if let Some(sni) = inb.reality.server_names.first() {
                        if !sni.is_empty() {
                            params.push(("sni".into(), sni.clone()));
                        }
                    }
                    if !inb.reality.spider_x.is_empty() {
                        params.push(("spx".into(), inb.reality.spider_x.clone()));
                    }
                    if !inb.flow.is_empty() && inb.transport == Transport::Tcp {
                        params.push(("flow".into(), inb.flow.clone()));
                    }
                }
            }
            match inb.transport {
                Transport::Ws | Transport::HttpUpgrade => {
                    if !inb.ws_path.is_empty() {
                        params.push(("path".into(), inb.ws_path.clone()));
                    }
                    if !inb.ws_host.is_empty() {
                        params.push(("host".into(), inb.ws_host.clone()));
                    }
                }
                Transport::Grpc => {
                    if !inb.grpc_service_name.is_empty() {
                        params.push(("serviceName".into(), inb.grpc_service_name.clone()));
                    }
                }
                Transport::Tcp => {}
            }
            let query: String = params
                .iter()
                .map(|(k, v)| format!("{k}={}", url_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!(
                "vless://{active_uuid}@{host}:{}?{query}#{enc_remark}",
                inb.port
            ))
        }
        Protocol::Vmess => {
            let net = match inb.transport {
                Transport::Tcp => "tcp",
                Transport::Ws => "ws",
                Transport::HttpUpgrade => "httpupgrade",
                Transport::Grpc => "grpc",
            };
            let tls_str = if inb.security == Security::Tls {
                "tls"
            } else {
                ""
            };
            let path = if inb.transport == Transport::Grpc {
                inb.grpc_service_name.as_str()
            } else {
                inb.ws_path.as_str()
            };
            let obj = json!({
                "v": "2",
                "ps": remark,
                "add": host,
                "port": inb.port.to_string(),
                "id": active_uuid,
                "aid": "0",
                "scy": "auto",
                "net": net,
                "type": "none",
                "host": inb.ws_host,
                "path": path,
                "tls": tls_str,
                "sni": inb.tls.sni,
            });
            let encoded = STANDARD.encode(obj.to_string().as_bytes());
            Some(format!("vmess://{encoded}"))
        }
        Protocol::Trojan => {
            let pass = if active_uuid != user.uuid {
                active_uuid
            } else {
                user.password.as_str()
            };
            let mut params: Vec<(String, String)> =
                vec![("type".into(), inb.transport.as_str().into())];
            match inb.security {
                Security::Tls => {
                    params.push(("security".into(), "tls".into()));
                    if !inb.tls.sni.is_empty() {
                        params.push(("sni".into(), inb.tls.sni.clone()));
                    }
                    if inb.tls.cert_path.is_empty() {
                        params.push(("allowInsecure".into(), "1".into()));
                    }
                }
                Security::Reality => {
                    params.push(("security".into(), "reality".into()));
                    params.push(("pbk".into(), inb.reality.public_key.clone()));
                    if let Some(sid) = inb.reality.short_ids.first() {
                        params.push(("sid".into(), sid.clone()));
                    }
                    if let Some(sni) = inb.reality.server_names.first() {
                        params.push(("sni".into(), sni.clone()));
                    }
                }
                Security::None => params.push(("security".into(), "none".into())),
            }
            if matches!(inb.transport, Transport::Ws | Transport::HttpUpgrade) {
                if !inb.ws_path.is_empty() {
                    params.push(("path".into(), inb.ws_path.clone()));
                }
                if !inb.ws_host.is_empty() {
                    params.push(("host".into(), inb.ws_host.clone()));
                }
            } else if inb.transport == Transport::Grpc && !inb.grpc_service_name.is_empty() {
                params.push(("serviceName".into(), inb.grpc_service_name.clone()));
            }
            let query: String = params
                .iter()
                .map(|(k, v)| format!("{k}={}", url_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!(
                "trojan://{}@{host}:{}?{query}#{enc_remark}",
                url_encode(pass),
                inb.port
            ))
        }
        Protocol::Shadowsocks => {
            let (_, user_psk_b64) = derive_user_ss2022_psk(&user.password, &inb.ss_method);
            let combined_pass = if inb.ss_method.contains("chacha") {
                inb.ss_server_key.clone()
            } else {
                format!("{}:{}", inb.ss_server_key, user_psk_b64)
            };
            let userinfo = format!("{}:{}", inb.ss_method, combined_pass);
            let encoded = STANDARD.encode(userinfo.as_bytes());
            Some(format!("ss://{encoded}@{host}:{}#{enc_remark}", inb.port))
        }
        Protocol::Hysteria2 => {
            let pass = if active_uuid != user.uuid {
                active_uuid
            } else {
                user.password.as_str()
            };
            let mut params: Vec<(String, String)> = Vec::new();
            if !inb.tls.sni.is_empty() {
                params.push(("sni".into(), inb.tls.sni.clone()));
            }
            if inb.tls.cert_path.is_empty() {
                params.push(("insecure".into(), "1".into()));
            }
            if !inb.hy2_obfs_password.is_empty() {
                params.push(("obfs".into(), "salamander".into()));
                params.push(("obfs-password".into(), inb.hy2_obfs_password.clone()));
            }
            let query: String = params
                .iter()
                .map(|(k, v)| format!("{k}={}", url_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let q = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            Some(format!(
                "hysteria2://{}@{host}:{}{q}#{enc_remark}",
                url_encode(pass),
                inb.port
            ))
        }
    }
}

pub fn build_all_share_links(
    state: &ServerState,
    user: &UserRecord,
    active_uuid: &str,
    host: &str,
) -> Vec<String> {
    state
        .inbounds
        .iter()
        .filter(|i| i.enabled && user.is_inbound_allowed(&i.tag))
        .filter_map(|i| build_share_link(i, user, active_uuid, host))
        .collect()
}

/// Build strict `sing-box` 1.11+ JSON config directly importable by `rcore` / `rcore-gui` / `sing-box`.
pub fn build_singbox_subscription(
    state: &ServerState,
    user: &UserRecord,
    active_uuid: &str,
    host: &str,
) -> String {
    let mut outbounds: Vec<Value> = Vec::new();
    let mut node_tags: Vec<String> = Vec::new();

    for inb in state
        .inbounds
        .iter()
        .filter(|i| i.enabled && user.is_inbound_allowed(&i.tag))
    {
        let tag = inb.tag.clone();
        let mut obj = match inb.protocol {
            Protocol::Vless => {
                let mut m = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": host,
                    "server_port": inb.port,
                    "uuid": active_uuid,
                });
                if inb.security == Security::Reality
                    && inb.transport == Transport::Tcp
                    && !inb.flow.is_empty()
                {
                    m["flow"] = json!(inb.flow);
                }
                m
            }
            Protocol::Vmess => json!({
                "type": "vmess",
                "tag": tag,
                "server": host,
                "server_port": inb.port,
                "uuid": active_uuid,
                "security": "auto",
                "alter_id": 0,
            }),
            Protocol::Trojan => {
                let pass = if active_uuid != user.uuid {
                    active_uuid
                } else {
                    user.password.as_str()
                };
                json!({
                    "type": "trojan",
                    "tag": tag,
                    "server": host,
                    "server_port": inb.port,
                    "password": pass,
                })
            }
            Protocol::Shadowsocks => {
                let (_, user_psk) = derive_user_ss2022_psk(&user.password, &inb.ss_method);
                let pw = if inb.ss_method.contains("chacha") {
                    inb.ss_server_key.clone()
                } else {
                    format!("{}:{}", inb.ss_server_key, user_psk)
                };
                json!({
                    "type": "shadowsocks",
                    "tag": tag,
                    "server": host,
                    "server_port": inb.port,
                    "method": inb.ss_method,
                    "password": pw,
                })
            }
            Protocol::Hysteria2 => {
                let pass = if active_uuid != user.uuid {
                    active_uuid
                } else {
                    user.password.as_str()
                };
                let mut m = json!({
                    "type": "hysteria2",
                    "tag": tag,
                    "server": host,
                    "server_port": inb.port,
                    "password": pass,
                    "tls": {
                        "enabled": true,
                        "server_name": if inb.tls.sni.is_empty() { host } else { &inb.tls.sni },
                        "insecure": inb.tls.cert_path.is_empty(),
                    }
                });
                if !inb.hy2_obfs_password.is_empty() {
                    m["obfs"] = json!({
                        "type": "salamander",
                        "password": inb.hy2_obfs_password,
                    });
                }
                m
            }
        };

        if inb.protocol != Protocol::Hysteria2 && inb.protocol != Protocol::Shadowsocks {
            match inb.security {
                Security::Tls => {
                    obj["tls"] = json!({
                        "enabled": true,
                        "server_name": if inb.tls.sni.is_empty() { host } else { &inb.tls.sni },
                        "insecure": inb.tls.cert_path.is_empty(),
                    });
                }
                Security::Reality => {
                    let fp = if inb.reality.fingerprint.trim().is_empty() {
                        "chrome"
                    } else {
                        inb.reality.fingerprint.trim()
                    };
                    obj["tls"] = json!({
                        "enabled": true,
                        "server_name": inb.reality.server_names.first().cloned().unwrap_or_else(|| "www.microsoft.com".into()),
                        "utls": { "enabled": true, "fingerprint": fp },
                        "reality": {
                            "enabled": true,
                            "public_key": inb.reality.public_key,
                            "short_id": inb.reality.short_ids.first().cloned().unwrap_or_default(),
                        }
                    });
                }
                Security::None => {}
            }

            match inb.transport {
                Transport::Ws => {
                    let mut tr = json!({ "type": "ws", "path": inb.ws_path });
                    if !inb.ws_host.is_empty() {
                        tr["headers"] = json!({ "Host": inb.ws_host });
                    }
                    obj["transport"] = tr;
                }
                Transport::HttpUpgrade => {
                    obj["transport"] = json!({
                        "type": "httpupgrade",
                        "path": inb.ws_path,
                        "host": inb.ws_host,
                    });
                }
                Transport::Grpc => {
                    obj["transport"] = json!({
                        "type": "grpc",
                        "service_name": inb.grpc_service_name,
                    });
                }
                Transport::Tcp => {}
            }
        }

        node_tags.push(inb.tag.clone());
        outbounds.push(obj);
    }

    if !node_tags.is_empty() {
        outbounds.insert(
            0,
            json!({
                "type": "selector",
                "tag": "proxy",
                "outbounds": node_tags,
            }),
        );
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let doc = json!({
        "log": { "level": "info" },
        "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 10808 }
        ],
        "outbounds": outbounds,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

/// Build Clash / ClashMeta (Mihomo) YAML subscription.
pub fn build_clash_subscription(
    state: &ServerState,
    user: &UserRecord,
    active_uuid: &str,
    host: &str,
) -> String {
    let mut proxies = String::new();
    let mut names = Vec::new();

    for inb in state
        .inbounds
        .iter()
        .filter(|i| i.enabled && user.is_inbound_allowed(&i.tag))
    {
        let name = format!("{}-{}", inb.tag, user.username);
        names.push(name.clone());

        match inb.protocol {
            Protocol::Vless => {
                proxies.push_str(&format!(
                    "  - name: \"{name}\"\n    type: vless\n    server: {host}\n    port: {}\n    uuid: {active_uuid}\n    udp: true\n    network: {}\n",
                    inb.port,
                    inb.transport.as_str()
                ));
                if inb.security == Security::Reality
                    && inb.transport == Transport::Tcp
                    && !inb.flow.is_empty()
                {
                    proxies.push_str(&format!("    flow: {}\n", inb.flow));
                }
                if inb.security == Security::Reality {
                    let sni = inb
                        .reality
                        .server_names
                        .first()
                        .map(|s| s.as_str())
                        .unwrap_or("www.microsoft.com");
                    let sid = inb
                        .reality
                        .short_ids
                        .first()
                        .map(|s| s.as_str())
                        .unwrap_or("");
                    let fp = if inb.reality.fingerprint.trim().is_empty() {
                        "chrome"
                    } else {
                        inb.reality.fingerprint.trim()
                    };
                    proxies.push_str(&format!(
                        "    tls: true\n    servername: {sni}\n    client-fingerprint: {fp}\n    reality-opts:\n      public-key: {}\n      short-id: {sid}\n",
                        inb.reality.public_key
                    ));
                } else if inb.security == Security::Tls {
                    proxies.push_str(&format!(
                        "    tls: true\n    servername: {}\n    skip-cert-verify: {}\n",
                        if inb.tls.sni.is_empty() { host } else { &inb.tls.sni },
                        inb.tls.cert_path.is_empty()
                    ));
                }
                if inb.transport == Transport::Ws {
                    proxies.push_str(&format!(
                        "    ws-opts:\n      path: \"{}\"\n",
                        inb.ws_path
                    ));
                    if !inb.ws_host.is_empty() {
                        proxies.push_str(&format!(
                            "      headers:\n        Host: \"{}\"\n",
                            inb.ws_host
                        ));
                    }
                } else if inb.transport == Transport::Grpc {
                    proxies.push_str(&format!(
                        "    grpc-opts:\n      grpc-service-name: \"{}\"\n",
                        inb.grpc_service_name
                    ));
                }
            }
            Protocol::Vmess => {
                proxies.push_str(&format!(
                    "  - name: \"{name}\"\n    type: vmess\n    server: {host}\n    port: {}\n    uuid: {active_uuid}\n    alterId: 0\n    cipher: auto\n    udp: true\n    network: {}\n",
                    inb.port,
                    inb.transport.as_str()
                ));
                if inb.security == Security::Tls {
                    proxies.push_str(&format!(
                        "    tls: true\n    servername: {}\n    skip-cert-verify: {}\n",
                        if inb.tls.sni.is_empty() { host } else { &inb.tls.sni },
                        inb.tls.cert_path.is_empty()
                    ));
                }
                if inb.transport == Transport::Ws {
                    proxies.push_str(&format!(
                        "    ws-opts:\n      path: \"{}\"\n",
                        inb.ws_path
                    ));
                    if !inb.ws_host.is_empty() {
                        proxies.push_str(&format!(
                            "      headers:\n        Host: \"{}\"\n",
                            inb.ws_host
                        ));
                    }
                } else if inb.transport == Transport::Grpc {
                    proxies.push_str(&format!(
                        "    grpc-opts:\n      grpc-service-name: \"{}\"\n",
                        inb.grpc_service_name
                    ));
                }
            }
            Protocol::Trojan => {
                let pass = if active_uuid != user.uuid {
                    active_uuid
                } else {
                    user.password.as_str()
                };
                proxies.push_str(&format!(
                    "  - name: \"{name}\"\n    type: trojan\n    server: {host}\n    port: {}\n    password: \"{pass}\"\n    udp: true\n    network: {}\n    sni: {}\n    skip-cert-verify: {}\n",
                    inb.port,
                    inb.transport.as_str(),
                    if inb.tls.sni.is_empty() { host } else { &inb.tls.sni },
                    inb.tls.cert_path.is_empty()
                ));
                if inb.transport == Transport::Ws {
                    proxies.push_str(&format!(
                        "    ws-opts:\n      path: \"{}\"\n",
                        inb.ws_path
                    ));
                    if !inb.ws_host.is_empty() {
                        proxies.push_str(&format!(
                            "      headers:\n        Host: \"{}\"\n",
                            inb.ws_host
                        ));
                    }
                } else if inb.transport == Transport::Grpc {
                    proxies.push_str(&format!(
                        "    grpc-opts:\n      grpc-service-name: \"{}\"\n",
                        inb.grpc_service_name
                    ));
                }
            }
            Protocol::Shadowsocks => {
                let (_, upsk) = derive_user_ss2022_psk(&user.password, &inb.ss_method);
                let pw = if inb.ss_method.contains("chacha") {
                    inb.ss_server_key.clone()
                } else {
                    format!("{}:{}", inb.ss_server_key, upsk)
                };
                proxies.push_str(&format!(
                    "  - name: \"{name}\"\n    type: ss\n    server: {host}\n    port: {}\n    cipher: {}\n    password: \"{pw}\"\n    udp: true\n",
                    inb.port, inb.ss_method
                ));
            }
            Protocol::Hysteria2 => {
                let pass = if active_uuid != user.uuid {
                    active_uuid
                } else {
                    user.password.as_str()
                };
                proxies.push_str(&format!(
                    "  - name: \"{name}\"\n    type: hysteria2\n    server: {host}\n    port: {}\n    password: \"{pass}\"\n    sni: {}\n    skip-cert-verify: {}\n",
                    inb.port,
                    if inb.tls.sni.is_empty() { host } else { &inb.tls.sni },
                    inb.tls.cert_path.is_empty()
                ));
                if !inb.hy2_obfs_password.is_empty() {
                    proxies.push_str(&format!(
                        "    obfs: salamander\n    obfs-password: \"{}\"\n",
                        inb.hy2_obfs_password
                    ));
                }
            }
        }
    }

    let mut group_entries = String::new();
    for n in &names {
        group_entries.push_str(&format!("      - \"{n}\"\n"));
    }

    format!(
        "mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\n\nproxies:\n{proxies}\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n{group_entries}\nrules:\n  - MATCH,PROXY\n"
    )
}
