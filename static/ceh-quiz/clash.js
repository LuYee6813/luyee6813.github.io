/* CEH 題庫的答案矛盾題：同一題在題庫出現兩次以上，答案卻不同。
   k：'X'＝題幹選項（幾乎）一字不差卻給不同答案；'V'＝同一題換了選項，答案看選項裡有沒有某個選項而定。
   p：X 組裡答案較站得住的那題。m：[[題號, 辨別句], ...]。背題模式（study.js）讀它，要在 study.js 之前載入。 */
window.CLASH=[
{"t":"Apache 過時版本防護","k":"X","tip":"題幹重點是缺更新的過時版本→屬修補管理；Q502 的 risk assessment 決定先修補哪裡較貼題","p":502,"m":[[34,"和 Q502 同題同選項，此題答 → Block 不必要 ports/協定"],[502,"和 Q34 同題同選項，此題答 → risk assessment 定修補順序"]]},
{"t":"STP 根橋保護","k":"X","tip":"新裝置搶 root bridge 是 Root Guard 的教科書情境；BPDU Guard 也能擋但不精準","p":39,"m":[[39,"和 Q481 同題同選項，此題答 → Root Guard"],[481,"和 Q39 同題同選項，此題答 → BPDU Guard"]]},
{"t":"繞過用戶端控制","k":"X","tip":"proxy（Burp）攔截改包是繞過 client-side 控制的標準做法；停用 JS 只對 JS 檢查有效","p":301,"m":[[82,"和 Q301 同選項，題幹寫 JavaScript-based → 停用 JS"],[301,"和 Q82 同選項，此題答 → Proxy 攔截並修改請求"]]},
{"t":"WPA/TKIP 注入解密","k":"X","tip":"封包注入/解密是 TKIP（RC4）的弱點，根因是沒用 AES；weak IVs 是 WEP 的經典答案","p":61,"m":[[61,"和 Q200 同選項（多寫 TKIP），此題答 → Lack of AES"],[200,"和 Q61 同選項，此題答 → Weak IVs"]]},
{"t":"搜尋結果導向假站","k":"V","tip":"有 Search Engine Phishing 選它；沒有才選 Pharming","m":[[92,"選項有 Search Engine Phishing → 選它"],[369,"選項沒有 Search Engine Phishing → Pharming"]]},
{"t":"Session 劫持最難偵測","k":"V","tip":"有 MitB 選它；否則 session replay；remote-access 版選 ARP spoofing","m":[[27,"無 MitB、有 session replay → 選它"],[134,"選項有 MitB → Man-in-the-Browser"],[76,"remote-access 版，無 MitB/replay → ARP spoofing"]]},
{"t":"SQLi 確認手法","k":"V","tip":"有 OR 1=1 類 payload 選它（安全、可觀察）；沒有才選 DROP TABLE","m":[[98,"OR 1=1 與 DROP TABLE 都有 → 選 ' OR '1'='1"],[435,"有 1 OR 1=1 → 選它"],[447,"有 1 OR 1=1 -- → 選它"],[640,"沒有 OR 1=1 → 唯一 SQLi 選項 DROP TABLE"]]},
{"t":"道德駭客 vs 惡意駭客","k":"V","tip":"有「same methods but do no harm」選它；沒有才選 with permission","m":[[204,"有 do no harm 選項 → 選它，別選偷卡的 permission"],[536,"沒有 do no harm 選項 → with permission"]]},
{"t":"開機自動執行持久化","k":"V","tip":"有 Registry run keys 選它；沒有才選 Scheduled tasks","m":[[236,"沒有 Registry run keys → Scheduled tasks"],[603,"有 Registry run keys → 選它，非 Scheduled Tasks"]]},
{"t":"防護完善 App 的劫持","k":"V","tip":"有「攻陷可信 CA」的 MitM 選它；否則有 token prediction 選它；都沒有才選 CSRF","m":[[17,"無 CA 攻陷、無 prediction（有 MFA）→ CSRF"],[91,"MitM 只是 cert 漏洞、無 CA 攻陷 → token prediction"],[365,"MitM 為 network-level → token prediction"],[415,"有 compromising a trusted CA → MitM"]]},
{"t":"最難偵測行動攻擊","k":"V","tip":"有 Mobile RAT 選它；沒有（healthcare 版）選 zero-day mobile exploits","m":[[583,"選項有 Mobile RAT → 選它"],[762,"無 RAT（healthcare 版）→ Zero-day exploits"]]}
];
