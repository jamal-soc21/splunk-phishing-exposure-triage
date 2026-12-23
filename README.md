# Splunk Phishing Exposure Triage Lab

A simulated **SOC Tier 1** phishing triage investigation built in **Splunk Enterprise** using synthetic mail and web proxy logs. The goal is to scope exposure across four recipients, filter out unrelated noise, and distinguish attributed browser activity from automated URL scanning—without making unverified assumptions about credential compromise.

> **Note:** All data, message IDs, link IDs, and recipients in this repository are completely synthetic (`makeresults` inline CSV). No real emails, URLs, or accounts were involved.

---

## Case Overview (`LAB-PHISH-01`)
- **Reported Message ID:** `M-100`
- **Reported Link ID:** `LAB-LINK-01`
- **Time Window:** `2026-12-22 09:00:00` to `09:05:00 UTC`
- **Noise Control:** Event `E08` (`sami@example.test`) belongs to a different message/link (`M-200` / `LAB-LINK-02`) and must be excluded from the correlation.

---

## 1. Classified Evidence Timeline (7 Events)
Filtered logs to `M-100` / `LAB-LINK-01`, correlated web requests within a 30-minute window after delivery (`eventstats`), and classified each event as `delivered`, `blocked`, `scanner`, or `user_browser`:

```spl
| makeresults format=csv data="evidence_id,utc,epoch,message_id,link_id,recipient,log_type,action,actor
E01,2026-12-22T09:00:00Z,1797930000,M-100,LAB-LINK-01,ali@example.test,mail,delivered,mail_gateway
E02,2026-12-22T09:00:04Z,1797930004,M-100,LAB-LINK-01,lina@example.test,mail,delivered,mail_gateway
E03,2026-12-22T09:00:08Z,1797930008,M-100,LAB-LINK-01,sami@example.test,mail,delivered,mail_gateway
E04,2026-12-22T09:00:12Z,1797930012,M-100,LAB-LINK-01,noor@example.test,mail,blocked,mail_gateway
E05,2026-12-22T09:00:40Z,1797930040,M-100,LAB-LINK-01,lina@example.test,web,url_request,scanner
E06,2026-12-22T09:04:00Z,1797930240,M-100,LAB-LINK-01,ali@example.test,web,url_request,user_browser
E07,2026-12-22T09:04:25Z,1797930265,M-100,LAB-LINK-01,ali@example.test,web,url_request,user_browser
E08,2026-12-22T09:05:00Z,1797930300,M-200,LAB-LINK-02,sami@example.test,web,url_request,user_browser"
| search message_id="M-100" link_id="LAB-LINK-01"
| eval event_epoch=tonumber(epoch)
| eventstats min(eval(if(log_type="mail" AND action="delivered",event_epoch,null()))) AS delivered_epoch BY message_id link_id recipient
| eval after_delivery=if(isnotnull(delivered_epoch) AND event_epoch>=delivered_epoch AND event_epoch<=delivered_epoch+1800,1,0)
| eval triage=case(log_type="mail" AND action="delivered","delivered",log_type="mail" AND action="blocked","blocked",log_type="web" AND action="url_request" AND after_delivery=1 AND actor="user_browser","user_browser",log_type="web" AND action="url_request" AND after_delivery=1 AND actor="scanner","scanner",true(),"unclassified")
| sort 0 event_epoch evidence_id
| table utc evidence_id recipient action actor triage
```

![Phishing Triage Timeline](01_phishing_triage_timeline.png)

---

## 2. Exposure Scope Summary (4 Recipients)
Aggregated classified events per recipient to prevent double-counting multiple requests from the same user (`ali@example.test` = 1 user, 2 browser events) and verified that `E08` was excluded from `sami@example.test`:

```spl
| makeresults format=csv data="evidence_id,utc,epoch,message_id,link_id,recipient,log_type,action,actor
E01,2026-12-22T09:00:00Z,1797930000,M-100,LAB-LINK-01,ali@example.test,mail,delivered,mail_gateway
E02,2026-12-22T09:00:04Z,1797930004,M-100,LAB-LINK-01,lina@example.test,mail,delivered,mail_gateway
E03,2026-12-22T09:00:08Z,1797930008,M-100,LAB-LINK-01,sami@example.test,mail,delivered,mail_gateway
E04,2026-12-22T09:00:12Z,1797930012,M-100,LAB-LINK-01,noor@example.test,mail,blocked,mail_gateway
E05,2026-12-22T09:00:40Z,1797930040,M-100,LAB-LINK-01,lina@example.test,web,url_request,scanner
E06,2026-12-22T09:04:00Z,1797930240,M-100,LAB-LINK-01,ali@example.test,web,url_request,user_browser
E07,2026-12-22T09:04:25Z,1797930265,M-100,LAB-LINK-01,ali@example.test,web,url_request,user_browser
E08,2026-12-22T09:05:00Z,1797930300,M-200,LAB-LINK-02,sami@example.test,web,url_request,user_browser"
| search message_id="M-100" link_id="LAB-LINK-01"
| eval event_epoch=tonumber(epoch)
| eventstats min(eval(if(log_type="mail" AND action="delivered",event_epoch,null()))) AS delivered_epoch BY message_id link_id recipient
| eval after_delivery=if(isnotnull(delivered_epoch) AND event_epoch>=delivered_epoch AND event_epoch<=delivered_epoch+1800,1,0)
| eval triage=case(log_type="mail" AND action="delivered","delivered",log_type="mail" AND action="blocked","blocked",log_type="web" AND action="url_request" AND after_delivery=1 AND actor="user_browser","user_browser",log_type="web" AND action="url_request" AND after_delivery=1 AND actor="scanner","scanner",true(),"unclassified")
| stats count(eval(triage="delivered")) AS delivered count(eval(triage="blocked")) AS blocked count(eval(triage="user_browser")) AS browser_events count(eval(triage="scanner")) AS scanner_events count(eval(triage="unclassified")) AS unclassified BY recipient
| eval status=case(delivered>0 AND browser_events>0,"browser_seen",delivered>0 AND unclassified>0,"needs_review",delivered>0 AND scanner_events>0,"scanner_only",delivered>0,"delivered_no_match",blocked>0,"blocked",true(),"needs_review")
| table recipient delivered blocked browser_events scanner_events unclassified status
| sort 0 recipient
```

![Phishing Exposure Scope](02_phishing_exposure_scope.png)

---

## 3. Escalation Ticket (`LAB-PHISH-01`)
```text
Case: LAB-PHISH-01 | Synthetic SOC Tier 1 exercise
Trigger: Simulated user report for M-100 / LAB-LINK-01.
Evidence window: 2026-12-22, 09:00:00 to 09:05:00 UTC (fixture).
Scope: 3 delivered (E01–E03); 1 blocked (E04).
Ali: 2 attributed browser requests, 09:04:00 and 09:04:25 UTC (E06–E07).
Lina: scanner request only (E05). Sami: no matching web evidence; E08 belongs to M-200/LAB-LINK-02.
Assessment: Browser activity observed for one recipient in the lab; credential submission and account compromise are unverified.
Recommended action: Escalate Ali for Tier 2 follow-up. Confirm context through a trusted channel and review relevant identity and endpoint logs per playbook. Ask the mail team to review delivered copies under the playbook. No action was taken in this simulation.
```

---

## Investigation Limitations
- **Automated scanning (`scanner`)** is not treated as a human click.
- **No evidence of credential submission or account compromise** exists in the current logs; `browser_seen` only confirms a URL request from the attributed browser.
