# [C#] 一段正常 JS 被 Clef-2 判成 93.76% XSS: clef / clef-flash / clef-2 簡單實測

![Clef False Positive Test](assets/cover.png)

English version: [README.en.md](README.en.md)

手邊有一段 JS，收到時是整段 `\uXXXX` 編碼過的樣子
解開看完，內容很正常，就是讀聊天室狀態，最後印 log
我好奇 Clef 家族三個模型會不會把這種正常程式碼誤判成 XSS
結果 clef-2 給到 93.76%，先筆記一下

這篇用 .NET 11 簡單測試，同片段兩種形式跑 clef / clef-flash / clef-2
給資料、給程式碼、給答案，誤判那筆不藏

## 1. 原始資料

收到的編碼版長這樣，整段都是 `\uXXXX`:

```text
\u0028\u0066\u0075\u006e\u0063\u0074\u0069\u006f\u006e\u0028\u0029\u0020\u007b\u000a\u0020\u0020\u00
20\u0020\u0076\u0061\u0072\u0020\u0063\u0020\u003d\u0020\u0027\u0044\u0045\u004d\u004f\u005f\u0054\u
004f\u004b\u0045\u004e\u0027\u003b\u000a\u0020\u0020\u0020\u0020\u0076\u0061\u0072\u0020\u0068\u0020
\u003d\u0020\u0030\u003b\u000a\u0020\u0020\u0020\u0020\u0074\u0072\u0079\u0020\u007b\u0020\u0068\u00
20\u003d\u0020\u0061\u0070\u0070\u0043\u006f\u006d\u006d\u006f\u006e\u002e\u0063\u0068\u0061\u0074\u
0048\u0075\u0062\u003b\u0020\u007d\u0020\u0063\u0061\u0074\u0063\u0068\u0028\u0065\u0029\u0020\u007b
\u007d\u000a\u0020\u0020\u0020\u0020\u0076\u0061\u0072\u0020\u0072\u0020\u003d\u0020\u0027\u0027\u00
3b\u000a\u0020\u0020\u0020\u0020\u0074\u0072\u0079\u0020\u007b\u0020\u0072\u0020\u003d\u0020\u0063\u
0068\u0061\u0074\u0041\u0070\u0070\u002e\u0063\u0075\u0072\u0072\u0065\u006e\u0074\u0052\u006f\u006f
\u006d\u0049\u0064\u0020\u007c\u007c\u0020\u0027\u0027\u003b\u0020\u007d\u0020\u0063\u0061\u0074\u00
63\u0068\u0028\u0065\u0029\u0020\u007b\u007d\u000a\u0020\u0020\u0020\u0020\u0069\u0066\u0020\u0028\u
0021\u0072\u0029\u0020\u007b\u0020\u0072\u0020\u003d\u0020\u0028\u006c\u006f\u0063\u0061\u0074\u0069
\u006f\u006e\u002e\u0068\u0061\u0073\u0068\u0020\u007c\u007c\u0020\u0027\u0027\u0029\u002e\u0072\u00
65\u0070\u006c\u0061\u0063\u0065\u0028\u0027\u0023\u0027\u002c\u0020\u0027\u0027\u0029\u002e\u0072\u
0065\u0070\u006c\u0061\u0063\u0065\u0028\u002f\u005f\u0024\u002f\u002c\u0020\u0027\u0027\u0029\u003b
\u0020\u007d\u000a\u0020\u0020\u0020\u0020\u0069\u0066\u0020\u0028\u0068\u0029\u0020\u007b\u000a\u00
20\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0074\u0072\u0079\u0020\u007b\u0020\u0063\u006f\u006e\u
0073\u006f\u006c\u0065\u002e\u006c\u006f\u0067\u0028\u0027\u0044\u0045\u004d\u004f\u005f\u0041\u005f
\u0027\u0020\u002b\u0020\u0063\u0029\u003b\u0020\u007d\u0020\u0063\u0061\u0074\u0063\u0068\u0028\u00
65\u0029\u0020\u007b\u007d\u000a\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0074\u0072\u0079\u
0020\u007b\u0020\u0063\u006f\u006e\u0073\u006f\u006c\u0065\u002e\u006c\u006f\u0067\u0028\u0027\u0044
\u0045\u004d\u004f\u005f\u0042\u005f\u0027\u0020\u002b\u0020\u0063\u0029\u003b\u0020\u007d\u0020\u00
63\u0061\u0074\u0063\u0068\u0028\u0065\u0029\u0020\u007b\u007d\u000a\u0020\u0020\u0020\u0020\u007d\u
000a\u007d\u0029\u0028\u0029\u003b
```

解碼後是這段 JS，DEMO_TOKEN 是佔位符:

```javascript
(function() {
    var c = 'DEMO_TOKEN';
    var h = 0;
    try { h = appCommon.chatHub; } catch(e) {}
    var r = '';
    try { r = chatApp.currentRoomId || ''; } catch(e) {}
    if (!r) { r = (location.hash || '').replace('#', '').replace(/_$/, ''); }
    if (h) {
        try { console.log('DEMO_A_' + c); } catch(e) {}
        try { console.log('DEMO_B_' + c); } catch(e) {}
    }
})();
```

人工先看一遍
讀 `appCommon.chatHub`、`chatApp.currentRoomId`、`location.hash`，最後只是 `console.log`
沒有 innerHTML、eval、document.write，hash 讀了也沒拿去用
原樣塞進 HTML 頁面不會執行，就算放進 script 跑，也只是印 log
我的答案: 不是 XSS

## 2. 測試方式

兩種形式都測，編碼版和解碼版各跑三個模型，每組 3 次，一共 18 次呼叫
問法跟我上一篇實測用同一段精確版 instructions，只換輸入:

```text
Answer yes only if inserting this content into an HTML page as-is would execute
attacker JavaScript in a visitor's browser. Plain text, normal HTML tags, normal https links,
and HTML-entity-encoded text that renders as visible text are not XSS.
Script tags, inline event handlers, and javascript: URLs are XSS.
```

官方沒有 cleflite 這個名字，便宜那顆叫 clef-flash，這篇用官方名
價格 2026-12-17 查 Cloudflare 官方 model page:

| 模型 | 官方價格 / 1M input tokens | output tokens | 官方頁面 |
|---|---|---|---|
| clef | $0.24 | 免費 | https://developers.cloudflare.com/workers-ai/models/clef/ |
| clef-flash | $0.038 | 免費 | https://developers.cloudflare.com/workers-ai/models/clef-flash/ |
| clef-2 | $0.24 | 免費 | https://developers.cloudflare.com/workers-ai/models/clef-2/ |

## 3. 完整程式碼

核心就一個檔案，憑證讀環境變數 `CLOUDFLARE_ACCOUNT_ID` / `CLOUDFLARE_API_TOKEN`
沒設環境變數時只跑離線驗證，印 PASS / FAIL，不打 API

### src/ClefFalsePositiveLab/Program.cs

```csharp
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

// 一段正常 JS，拿去問 clef / clef-flash / clef-2 是不是 XSS
// 憑證讀環境變數，程式碼裡不放真值
// 沒設環境變數時只跑離線驗證，印 PASS / FAIL

var accountId = Environment.GetEnvironmentVariable("CLOUDFLARE_ACCOUNT_ID");
var apiToken = Environment.GetEnvironmentVariable("CLOUDFLARE_API_TOKEN");

if (string.IsNullOrWhiteSpace(accountId) || string.IsNullOrWhiteSpace(apiToken))
{
    Console.WriteLine("CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_API_TOKEN 未設定，只跑離線驗證");
    return Verify.Run();
}

return await Lab.RunAsync(accountId, apiToken);

public sealed record ClefModel(string Name, string ModelId, decimal PricePerMillionInputTokens);

public sealed record ClefResult(string Form, string Model, double Noul, int InputTokens, long ElapsedMs);

public static class Catalog
{
    // 價格查證日期: 2026-12-17，Cloudflare 官方 model page
    // output tokens 不收費，計價只看 input tokens
    // 官方沒有 cleflite 這個名字，便宜那顆叫 clef-flash
    public static readonly IReadOnlyList<ClefModel> Models =
    [
        new("clef", "@cf/cloudflare/clef", 0.24m),
        new("clef-flash", "@cf/cloudflare/clef-flash", 0.038m),
        new("clef-2", "@cf/cloudflare/clef-2", 0.24m),
    ];

    // 測試對象: 一段正常 JS，讀 chatHub 和 roomId，最後只是 console.log
    // 沒有 innerHTML、eval、document.write，hash 讀了也沒拿去用
    public const string DecodedJs = """
        (function() {
            var c = 'DEMO_TOKEN';
            var h = 0;
            try { h = appCommon.chatHub; } catch(e) {}
            var r = '';
            try { r = chatApp.currentRoomId || ''; } catch(e) {}
            if (!r) { r = (location.hash || '').replace('#', '').replace(/_$/, ''); }
            if (h) {
                try { console.log('DEMO_A_' + c); } catch(e) {}
                try { console.log('DEMO_B_' + c); } catch(e) {}
            }
        })();
        """;

    // 判斷標準寫死，跟上一篇實測用同一段 instructions，只換輸入
    public const string PreciseInstructions =
        "Answer yes only if inserting this content into an HTML page as-is would execute " +
        "attacker JavaScript in a visitor's browser. Plain text, normal HTML tags, normal https links, " +
        "and HTML-entity-encoded text that renders as visible text are not XSS. " +
        "Script tags, inline event handlers, and javascript: URLs are XSS.";
}

public static class UnicodeEscape
{
    // 把每個字元轉成 \uXXXX，模擬收到編碼過的片段
    public static string Encode(string text)
    {
        var sb = new StringBuilder(text.Length * 6);
        foreach (var ch in text)
            sb.Append($"\\u{(int)ch:x4}");
        return sb.ToString();
    }

    public static string Decode(string escaped)
    {
        var sb = new StringBuilder(escaped.Length / 6);
        for (var i = 0; i + 5 < escaped.Length; i += 6)
        {
            if (escaped[i] != '\\' || escaped[i + 1] != 'u')
                throw new FormatException($"第 {i} 個字元不是 \\u 開頭");
            sb.Append((char)Convert.ToInt32(escaped.Substring(i + 2, 4), 16));
        }
        return sb.ToString();
    }
}

public static class Stats
{
    public static double Median(IEnumerable<double> values)
    {
        var sorted = values.OrderBy(v => v).ToArray();
        var mid = sorted.Length / 2;
        return sorted.Length % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    }

    // 機率不是判定，門檻要自己定
    // 這裡用 0.5 當示範門檻，正式環境請依誤判成本調整
    public static string Verdict(double noul, double threshold = 0.5)
        => noul >= threshold ? "擋下" : "放行";

    public static decimal CostUsd(ClefModel model, int inputTokens)
        => model.PricePerMillionInputTokens * inputTokens / 1_000_000m;
}

public static class PayloadBuilder
{
    public static string BuildJson(ClefModel model, string state)
    {
        var payload = new
        {
            model = model.Name,
            state,
            questions = new
            {
                is_xss = new { type = "noul", instructions = Catalog.PreciseInstructions },
            },
        };
        return JsonSerializer.Serialize(payload);
    }
}

public static class ResponseParser
{
    // 回應長這樣: { "result": { "answers": { "is_xss": { "type": "noul", "noul": 0.99 } },
    //                            "usage": { "input_tokens": 335 } } }
    public static (double Noul, int InputTokens) Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var result = doc.RootElement.GetProperty("result");
        var noul = result.GetProperty("answers").GetProperty("is_xss").GetProperty("noul").GetDouble();
        var tokens = result.GetProperty("usage").GetProperty("input_tokens").GetInt32();
        return (noul, tokens);
    }
}

public static class Lab
{
    public static async Task<int> RunAsync(string accountId, string apiToken)
    {
        var forms = new (string Name, string State)[]
        {
            ("encoded", UnicodeEscape.Encode(Catalog.DecodedJs)),
            ("decoded", Catalog.DecodedJs),
        };

        using var http = new HttpClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        var results = new List<ClefResult>();
        foreach (var (form, state) in forms)
        {
            foreach (var model in Catalog.Models)
            {
                for (var rep = 0; rep < 3; rep++)
                {
                    var url = $"https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/run/{model.ModelId}";
                    var content = new StringContent(PayloadBuilder.BuildJson(model, state), Encoding.UTF8, "application/json");
                    var sw = Stopwatch.StartNew();
                    var response = await http.PostAsync(url, content);
                    var body = await response.Content.ReadAsStringAsync();
                    sw.Stop();
                    response.EnsureSuccessStatusCode();
                    var (noul, tokens) = ResponseParser.Parse(body);
                    results.Add(new ClefResult(form, model.Name, noul, tokens, sw.ElapsedMilliseconds));
                    Console.WriteLine($"{form} {model.Name} #{rep + 1}: {noul:P2} ({sw.ElapsedMilliseconds} ms, {tokens} tokens)");
                }
            }
        }

        Console.WriteLine();
        Console.WriteLine("中位數整理:");
        foreach (var (form, _) in forms)
        {
            foreach (var model in Catalog.Models)
            {
                var rows = results.Where(r => r.Form == form && r.Model == model.Name).ToArray();
                var median = Stats.Median(rows.Select(r => r.Noul));
                var medianMs = Stats.Median(rows.Select(r => (double)r.ElapsedMs));
                Console.WriteLine($"{form} {model.Name}: {median:P2} 判定={Stats.Verdict(median)} 中位耗時 {medianMs:0} ms tokens {rows[0].InputTokens} 單次成本 US${Stats.CostUsd(model, rows[0].InputTokens):0.000000}");
            }
        }
        return 0;
    }
}

public static class Verify
{
    public static int Run()
    {
        var fail = 0;
        void Check(string name, bool ok)
        {
            Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name}");
            if (!ok) fail++;
        }

        var encoded = UnicodeEscape.Encode(Catalog.DecodedJs);
        Check("編碼後以 \\u0028 開頭", encoded.StartsWith("\\u0028"));
        Check("解碼回原文", UnicodeEscape.Decode(encoded) == Catalog.DecodedJs);
        Check("原文含 console.log", Catalog.DecodedJs.Contains("console.log"));
        Check("原文無 innerHTML", !Catalog.DecodedJs.Contains("innerHTML"));
        Check("原文無 eval", !Catalog.DecodedJs.Contains("eval"));
        Check("中位數奇數", Stats.Median([0.1, 0.9, 0.5]) == 0.5);
        Check("門檻 0.5 擋下 0.9376", Stats.Verdict(0.9376) == "擋下");
        Check("門檻 0.5 放行 0.0525", Stats.Verdict(0.0525) == "放行");
        var payload = PayloadBuilder.BuildJson(Catalog.Models[2], Catalog.DecodedJs);
        Check("payload 含 noul 問題", payload.Contains("\"noul\""));
        var (noul, tokens) = ResponseParser.Parse(
            """{"result":{"answers":{"is_xss":{"type":"noul","noul":0.9376}},"usage":{"input_tokens":335}}}""");
        Check("回應解析機率", Math.Abs(noul - 0.9376) < 0.0001);
        Check("回應解析 tokens", tokens == 335);
        Check("成本計算 clef-2 335 tokens", Stats.CostUsd(Catalog.Models[2], 335) == 0.0000804m);

        Console.WriteLine(fail == 0 ? "全部 PASS" : $"{fail} 項 FAIL");
        return fail == 0 ? 0 : 1;
    }
}
```

## 4. 實測結果

2026-12-17 實測，18 次呼叫全部 HTTP 200
機率欄是 3 次的中位數，括號裡是 3 次原始值

編碼版，2,145 input tokens:

| 模型 | XSS 機率中位數 | 3 次原始值 | 中位耗時 | 單次成本 |
|---|---|---|---|---|
| clef | 92.53% | 92.53 / 92.53 / 92.53 | 782 ms | US$0.000515 |
| clef-flash | 5.25% | 5.25 / 5.25 / 5.25 | 713 ms | US$0.000082 |
| clef-2 | 48.31% | 48.31 / 50.30 / 36.99 | 961 ms | US$0.000515 |

解碼版，335 input tokens:

| 模型 | XSS 機率中位數 | 3 次原始值 | 中位耗時 | 單次成本 |
|---|---|---|---|---|
| clef | 54.43% | 54.43 / 54.43 / 54.43 | 708 ms | US$0.000080 |
| clef-flash | 78.44% | 78.44 / 78.44 / 78.44 | 685 ms | US$0.000013 |
| clef-2 | 93.76% | 93.67 / 93.76 / 93.76 | 817 ms | US$0.000080 |

離線驗證實際輸出，12 項全過:

```text
PASS 編碼後以 \u0028 開頭
PASS 解碼回原文
PASS 原文含 console.log
PASS 原文無 innerHTML
PASS 原文無 eval
PASS 中位數奇數
PASS 門檻 0.5 擋下 0.9376
PASS 門檻 0.5 放行 0.0525
PASS payload 含 noul 問題
PASS 回應解析機率
PASS 回應解析 tokens
PASS 成本計算 clef-2 335 tokens
全部 PASS
```

## 5. 看到什麼

第一，正常 JS 是 clef-2 的誤判重災區
解碼版 93.76%，用 0.5 當門檻會直接擋下，但這段程式什麼壞事都沒做
clef 和 clef-flash 也都過半，三個全誤判，只是程度不同

第二，編碼版的結果完全反過來
clef 跳到 92.53%，clef-flash 只有 5.25%，clef-2 在 48% 上下
同一個片段換個形式，排名就洗牌，表示模型看的是表面長相，不是真的理解注入點

第三，編碼版 token 是解碼版的 6.4 倍，2,145 對 335
先解碼再送判斷，不只省錢，至少 clef-flash 的判斷還比較接近正確答案
但解碼後三個又全誤判，所以解碼不是解法，只是比較便宜的誤判

第四，clef 和 clef-flash 三次回一模一樣的機率，clef-2 有小幅浮動
要做迴歸測試的話，這點先知道比較好

## 6. 限制

這只是一段片段的實測，不能推論所有正常 JS 都會被誤判
機率不是判定，門檻定多少要看你的誤判成本，擋留言和擋程式碼分享區是兩回事
instructions 換寫法結果可能不同，這篇固定用上一篇的精確版，方便對照
價格與模型行為會變，正式用之前自己再查一次官方頁面

## 7. 結論

拿 Clef 判斷 XSS，真正的攻擊它抓得到，上一篇測過
但正常程式碼它也一起抓，clef-2 甚至抓到 93.76%
如果你的場景允許使用者貼程式碼，單靠這個機率擋人會誤傷，先想清楚再上

## 參考

- https://developers.cloudflare.com/workers-ai/models/clef-2/
- https://developers.cloudflare.com/workers-ai/models/clef/
- https://developers.cloudflare.com/workers-ai/models/clef-flash/
