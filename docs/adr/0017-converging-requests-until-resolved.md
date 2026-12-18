# 0017. vuln-responder への依頼を、解決するまで見直し続ける（収束）

- Date: 2026-12-17
- Status: Accepted（ADR 0009・0011 の「同じ組で 2 度は頼まない」「初めて見てから 7 日の内だけ」を覆す。2026-12-18 にレビューを受けて、読めない PR・送ったか分からない依頼・branch の読みの失敗の扱い、状態の保存の順序と、応答の消えた保存の扱い（通信断の間も、古い版を読み直した後に遅れてされた場合も、結果の分からない書き込みを忘れない）、branch の世代の探し方を足した）

## Context

v0.5.2 の集計役は、依頼を「一度頼んだら二度と頼まない」形で持っていた（ADR 0009・0011）。

- Task が `completed`・`canceled` で終わると、返事の中身によらず、送った発見を「頼んだ組」に入れ、二度と頼まない
- 失敗は 10・20・40・80 分後に送り直し、5 回目の失敗でも「頼んだ組」に入れる
- 版上げでないきっかけ（`triage`）は、初めて見てから 7 日の内だけ頼む

2026-12-17 の本番では、Critical 12 件のうち 7 件（Longhorn の 5 イメージ、MetalLB の 2 イメージ）が、
vuln-responder が PR を出せないまま `completed` で終わり、「頼んだ組」に入って止まっていた。
理由は、版を書いているのが vuln-responder の書けないファイル（Longhorn の更新スクリプト）だった、
PR を出したが開いたまま、VEX の PR はマージされたが本体は直っていない、などである。
集計役は「頼んだ」ことしか覚えておらず、「その後どうなったか」を見ないので、誰も次の一手を打たなかった。

ユーザーの要求は「色々な箇所でエラーが起きても最終的には解決するように収束してほしい」である（タスクのゴール 10、契約 H）。
進み具合を持つのは集計役だけにし、github-writer や vuln-responder のメモリ上の待ちが消えても、
集計役の次の一巡で取り戻せることを要件にする。

## Decision

### 状態から毎回決める（level-triggered）

「頼んだ組」をやめる。集計役は巡回ごとに、**いまの発見と前回の依頼の記録** から、発見ごとに「誰の番か」と、
target ごとに「いま頼むか」を決め直す。記録は「二度と頼まない」印ではなく、前回いつ何を頼み、何が返ったかである。

状態の ConfigMap（ADR 0006）の依頼の記録（target ごと）に持つもの:

| 項目 | 中身 |
|---|---|
| 送った発見 | 前回の依頼に入れた発見の鍵（下記） |
| branch | 前回の依頼で渡した branch の名前と、その世代 |
| 返事 | 返事の塊の `outcome`・`turn`・`reason`・`pr`・`renovate-branch` と、読んだ時刻 |
| 失敗 | 続けて失敗した回数と、次に試す時刻 |
| context・Task | 今までどおり（ADR 0009） |

発見ごとに「誰の番か」と、その番になった時刻も、状態に持つ（再起動しても「いつから」を失わない）。

### 発見の鍵

`<image>|<脆弱性>|<パッケージ>|<動いている版の digest>|<Trivy の修正版>|<直った版の候補の digest>`。
前回送った鍵に今の鍵が無いことが「状況が変わった」の意味である。次のどれでも鍵が変わる。

- 本番で動く版が変わった（digest）
- 新しい修正版が出た（Trivy の修正版、上流やリリースの直った版の候補の digest）
- 新しい発見が出た、または、人の番などで前回送らなかった発見が vuln-responder の番に戻った

返事の PR を発見に結び付ける（ADR 0014）ときは、今までどおり先頭の 3 つだけを読む。

### 解決の定義

次のどちらかなら解決とし、もう頼まない。

- 本番で動く image の新しいスキャン（VulnerabilityReport）にその発見が無い
- その発見に当たる VEX の status が `not_affected` か `fixed`

古い image が止まっただけで、同じ名前の新しい image のスキャンがまだ無いときは、解決にしない（下の `unknown`）。

### 誰の番か

追う発見は `--responder-severities`（既定 `CRITICAL`）の重大度のものである。それ以外は `none`。
上から順に、最初に当てはまるもので決める。

| 順 | 条件 | 誰の番 | 頼むか |
|---|---|---|---|
| 1 | VEX の status が `not_affected`・`fixed` | `none`（解決） | 頼まない |
| 2 | 段階が `pending`（候補がまだスキャンされていない） | `unknown` | 頼まない |
| 3 | 段階が `in-git`（版上げはマージ済み） | `user`（本番への apply 待ち） | 頼まない |
| 4 | 段階が `fixed-in-main` | `automation`（リリース待ち。ADR 0012） | 頼まない |
| 5 | その target の branch に開いている PR がある、または発見に結び付いた開いている PR（ソース側・マニフェスト側・VEX、ADR 0014）がある | `user`（レビュー待ち） | 頼まない |
| 6 | VEX があり、見直す期限（`review-by`）の前（`upstream`・`in-progress`・`investigating`） | `upstream` | 頼まない |
| 7 | 修正版が無く、段階が `unfixed`・`unscannable` | `upstream`（修正版待ち） | 頼まない |
| 8 | `mode` が `vex-only` で、段階が `fixed-in-release` | `user`（版上げ待ち） | 頼まない |
| 9 | 以下、vuln-responder が答える発見 | 下の表 | 下の表 |

順 9 の発見は、target の次の依頼にすべて入れる（ADR 0009 と同じく、target の全体を見せる）。
そのうち 1 つでも「頼む」なら、その target に頼む。

| 前回の記録 | 誰の番 | 頼むか |
|---|---|---|
| Task が走っている | `responder`（依頼中） | 待つ |
| 記録が無い・まだ送っていない | `responder` | 頼む |
| 前回送った鍵に今の鍵が無い | `responder`（状況が変わった） | 頼む |
| 失敗が続いている | `responder` | 次に試す時刻になったら頼む |
| VEX の見直す期限が、前回送った後に過ぎた | `responder` | 頼む |
| `outcome: pr` で、その PR がマージ済みか閉じた（まだ直っていない） | `responder` | 頼む |
| `outcome: pr` で、その PR が開いている | `user` | 頼まない |
| `outcome: pr` で、その PR がまだ読めていない（返事から 1 日の内） | `user` | 頼まない |
| `outcome: pr` で、その PR が返事から 1 日たっても読めない | `responder` | 頼む（頼む前に branch を読む） |
| 前回の依頼が届いたか分からない（下の「送る前の保存と、届いたか分からない依頼」） | `responder` | 送った時刻から 60 分たったら、branch を読んでから頼む |
| `outcome: renovate-kicked` で、`renovate-branch` の PR が開いている | `user` | 頼まない |
| `outcome: renovate-kicked` で、まだ PR が出ていない（1 日の内） | `automation` | 頼まない |
| `outcome: renovate-kicked` で、1 日たっても PR が出ない | `responder` | 頼む（失敗と同じ扱い） |
| `outcome: waiting` | 返事の `turn`（無ければ `user`） | 見直しまで頼まない |
| `outcome: not-needed`（PR なし） | `user` | 見直しまで頼まない |
| v0.5 までの記録（返事の塊が無い） | `user` | 見直しまで頼まない |

- **見直し**: 前回の依頼から `--responder-review-interval`（既定 7 日）たてば、変化が無くても頼み直す
- `not-needed` で VEX の PR を出したときは、係は `pr` を返す（契約 H）。PR なしの `not-needed` は解決にしない。解決は上の定義だけである
- 同時に走らせる依頼は 1 件、巡回は `--responder-poll-interval`（既定 1 分）のまま（ADR 0009）。頼む target は名前の順に選ぶ
- 頼む判断は、リポジトリとレジストリを 1 回読み終えた後に限る。読む前は PR が見えず、開いた PR のある target に頼んでしまうからである

### 失敗の扱い

失敗は次のとおり。**上限は無く**、あきらめない。

- 送れない（通信・認証・JSON-RPC のエラー、503 を含む）、Task が `failed`・`rejected`、`--responder-task-timeout` を過ぎた、
  vuln-responder が Task を知らない
- 返事に契約 H の塊が無い、`outcome` が分からない、`outcome: pr` なのに PR の URL が無い、`outcome: renovate-kicked` なのに branch が無い
- `outcome: failed`

待つ時間は 10 分から倍にし、`--responder-max-backoff`（既定 1 日）で止める（10・20・40・80・160・320・640・1280 分、以後 1 日）。
返事の塊を読めたら、失敗の回数を 0 に戻す。`canceled` は返事として読み、塊が無ければ失敗にする。

### 送る前の保存と、届いたか分からない依頼

送った後に状態を保存できなかった、送った直後に再起動した、送ったが返事の前に接続が切れた、のどれでも、
次の巡回で同じ target にすぐ送り直すと、vuln-responder の側で同じ仕事が 2 つ並ぶ。これを避ける。

- 送る前に、試行（試行の ID・送る時刻・branch・送る発見）を状態の ConfigMap に保存する。保存できなければ送らない（次の巡回でやり直す）
- 試行の ID を A2A の `messageId` に使う。context を知らないと言われて送り直すときは、ID の末尾に `-1` を付ける
- 送った結果を 2 つに分ける
  - **断られた**（vuln-responder が受け付けなかったと分かる）: JSON-RPC のエラー、HTTP の 503 など 502・504 以外の 200 でない応答。失敗として、10 分から倍々で頼み直す
  - **届いたか分からない**: 接続が切れた・time out、HTTP の 502・504、応答が読めない。状態を `unsure` にする
- 状態の保存は 1 つずつ行う。保存する内容を状態から読む前に保存の lock を取り、ConfigMap への書き込みが終わるまで持つ。
  巡回ごとの評価の保存が、依頼の試行より前に読んだ内容を、試行の保存の後に書いて消すことが無いようにするためである
  （ConfigMap の Update は保存役の覚えた resourceVersion を付けるが、それは直前の自分の保存で進んでいるので、Store の中の排他では防げない）。
  保存の間に変わった分は、保存が終わっても「まだ保存していない」として残す
- 保存したまま結果が残っていない試行（状態が `sending`、再起動の後に見つかる）と `unsure` の試行は、送った時刻から 60 分
  （vuln-responder の 1 件の上限時間 `taskTimeLimit`）たつまで、その target に何もしない。たったら、ふつうの依頼と同じく
  branch の PR を読み、開いていれば頼まず、無ければ頼み直す
- vuln-responder の側で `messageId` の重複を退けることは、この ADR の範囲の外である（fraction-agents への申し送り）。
  集計役の側の 60 分の待ちと branch の照合で、ふだんの二重の依頼は防げる。60 分を超えて動く仕事が開いた PR をまだ作っていない場合だけが残る

### 応答の消えた保存

ConfigMap の Create・Update が失敗と答えても、API サーバーでは書き込まれていることがある（応答が time out で消えた場合など）。
覚えた resourceVersion が古いまま次の保存を送ると、以後ずっと conflict になり、再起動まで保存も依頼も止まる。

- 書き込みが失敗したら（conflict・time out・そのほかどの失敗でも）、その書き込みの結果は分からないものとし、
  内容と、基にした resourceVersion（作るときは無し）を覚えて、ConfigMap を読み直す
- 結果の分からない書き込みがある間は、次の保存でも、書く前に必ず読み直す。読めなければ書かずに失敗とする（呼び出し側は次の巡回でやり直す）
- 結果の分からない書き込みは、次のどちらかが分かるまで覚えておく
  - **された**: 読み直した中身がその書き込みの内容だった
  - **もうされない**: 読み直した版が、その書き込みの基にした版と違い、中身もその書き込みではなかった（基にした版が古くなったので、遅れて届いても conflict になる）。
    自分の書き込みが成功したときも同じ（それより前の版を基にした書き込みは、もうされない）

  基にした版そのものを読み直しただけでは、どちらとも言えない（API サーバーの中で遅れてされることがある）ので、覚えたままにする
- 読み直した中身が、この tracker が最後に確かめた内容か、結果の分からない書き込みの内容と同じなら、自分のものとしてその resourceVersion を覚える。
  それがいま書こうとした内容と同じなら保存は終わり、違えば書く（1 回の保存で書くのは 2 度まで）。
  遅れてされた書き込みのせいで conflict になっても、読み直せばその内容が見え、自分のものとして続けられる
- どちらでもなければ、ほかの誰かが書いたものなので、上書きせずに失敗とする（単一 replica と Recreate の前提が崩れている）
- ConfigMap が無ければ作り直す（結果の分からない Update は、もうされない）

### 読めない PR

`outcome: pr` の PR は `--git-interval` ごとに状態を読む（ADR 0014）。読めないうちは開いているものとして `user` の番にするが、
返事から 1 日（定数）たっても読めなければ頼み直す。読めない PR を開いていると見続けて、7 日の見直しまで止まらないようにするためである。
PR の URL として受け付けるのは、PR の状態を読むときと同じ規則（`https://github.com/<owner>/<repo>/pull/<1 以上の番号>`）で読めるものだけにした。
返事の塊の `pr` がこれに当たらなければ、返事の text の PR の URL を探し、それも無ければ読めない返事（失敗）とする。

### branch

契約 H のとおり、target から branch の名前を決め、依頼の text と data（キー `branch`）の両方で渡す。

| target | branch |
|---|---|
| ソースのリポジトリ `<owner>/<repo>` | `vuln-responder/src-<owner>-<repo>` |
| イメージ | `vuln-responder/img-<image の / と . と : を - にしたもの>` |

- 世代 2 以降は末尾に `-2`・`-3`… を付ける。世代は依頼の記録に持つ
- 頼む直前に、その branch の PR を、ソースのリポジトリ（source のとき）と、`--fleet-infra`・`--manifests` のリポジトリで読む
  （`GET /repos/{repo}/pulls?state=all&head=<owner>:<branch>`）。開いた PR があれば頼まない。
  開いたものが無く、マージ済みか閉じた PR があれば世代を 1 つ上げ、上げた名前でもう一度読む（世代の上限は無い）
- 読めなければ頼まず、その target に次に読む時刻を記録する。間隔は依頼の失敗と同じく 10 分から倍々で最大 `--responder-max-backoff`。
  失敗の回数と理由は依頼の記録に残し、`vuln_tracker_sync_errors_total{target="pull-requests"}` に数え、誰の番かの理由にも出す。
  読めなかったらその巡回は終える（GitHub が落ちていれば、ほかの target も読めないため）
- 開いた PR があって頼まなかった target は、10 分は読み直さない（その間に `--git-interval` ごとの開いた PR の一覧に載る）
- 1 巡回（1 分）の読みは 6 回まで。1 つの世代は途中で止めずに読み切るので、残りが 1 つの世代の分（リポジトリの数）に足りなければ、
  その巡回は終える。探しかけの世代は依頼の記録に残し、次の巡回はそこから読む（多くの世代が使用済みでも、読みの数が増えずに進む）
- 依頼の記録の世代は、前回の依頼の世代か、探している途中の世代である。探しただけの target の記録は、
  `vuln_tracker_responder_request_info` に出さない
- 開いた PR は、巡回ごとの判断（順 5）でも、`--git-interval` ごとに読む開いた PR の一覧（ADR 0014）の head の branch から見つける。
  頼む直前の読みは、その一覧の後に開いた PR と、マージ済み・閉じた PR を見るためである

### 返事

返事の text の末尾の、契約 H の塊（`vuln-triage-result/v1` の行の後、`key: value` を 1 行 1 つ、空行まで）を読む。
複数あれば最後のものを使う。未知のキー・知らない `turn` の値は無視する。`pr` が塊に無ければ、返事の text の最初の PR の URL を使う。
記録の `summary` は今までどおり返事の先頭の 1 行である。

### 見せ方

- JSON の API（ADR 0015）の各発見に `turn`（`who`・`reason`・`since`）を足す
- メトリクス（ADR 0005）に `vuln_tracker_finding_turn`・`vuln_tracker_finding_turn_since_timestamp_seconds`・
  `vuln_tracker_reconcile_timestamp_seconds`・`vuln_tracker_scan_success_timestamp_seconds` を足す
  - 発見ごとの系列は `image`・`vulnerability_id`・`package` ごとに 1 つ。同じ名前の image の版が 2 つ動いていて番が違うときは、
    `responder`・`automation`・`unknown`・`user`・`upstream` の順に先のものを出す（アラートが見たいのは機械の番だからである）
  - 「その番になった時刻」は、同じ `who` が続く限り変わらない
  - 一巡の時刻は、リポジトリとレジストリを読み終えた後の評価で、追う発見すべての番を決め終えた時刻である（1 分ごと）
- 本番から消えた発見で、同じ名前の image がどれも動いていないもの（版が替わり、新しい版のスキャンがまだ無い）は、
  `unknown` として 1 日だけ残す。同じ名前の image のスキャンが出て、そこに無ければ解決として消す。1 日たっても出なければ消す
  （ワークロードそのものを消した場合）
- 週次ダイジェスト（ADR 0006）に「誰の番か」の節を足し、追う発見の番と理由を並べる。依頼の節の要約は、返事の塊があれば `outcome` と `reason` にする
- `vuln_tracker_responder_request_info` は残す。意味は変えない（target ごとの最後の依頼の Task の状態）。返事の塊が読めず失敗にしたときも、
  `state` は Task の状態（`completed` など）のままなので、失敗かどうかは `vuln_tracker_finding_turn` の理由かダイジェストで見る

### フラグ

| フラグ | 既定 | 意味 |
|---|---|---|
| `--responder-severities` | `CRITICAL` | 解決まで追い、頼む重大度 |
| `--responder-review-interval` | `168h` | 変化が無くても頼み直すまでの時間 |
| `--responder-max-backoff` | `24h` | 失敗の後に待つ時間の上限 |
| `--responder-new-within` | （効かない） | 受け付けるが使わない。古い Deployment の引数で起動に失敗しないため |

Renovate の PR を待つ 1 日、読めない PR を待つ 1 日、届いたか分からない依頼を待つ 60 分、消えた発見を `unknown` に残す 1 日、
1 巡回の branch の読みの数（6）は、定数にした。変える理由が今のところ無いからである。

### 移行

- v0.5 の状態はそのまま読める。足した項目はどれも省略できる
- v0.5 の「頼んだ組」は、次の依頼を送るまで「前回送った発見」として読む。発見の先頭の 3 つ（`<image>|<脆弱性>|<パッケージ>`）が
  一致すれば、版によらず送ったものとみなす。返事の塊が無いので、`user` の番として、前回から 7 日たったら頼み直す。
  本番の止まっていた 7 件は 11 月の依頼なので、v0.6 にした直後の巡回から順に頼み直される
- 次の依頼を送ったら、その target の「頼んだ組」は消す

### GitHub の rate limit の見積もり（ADR 0014 に足す分）

| 読むもの | いつ | 1 時間 |
|---|---|---|
| 頼む直前の branch の PR | 頼む 1 回ごとに、リポジトリ 2〜3 つ × 世代（ふつう 1）。1 巡回に 6 回まで | 下記 |

頼む回数は、target が 20 として、見直しで 1 target に 7 日に 1 回、失敗が続けば 1 target に 1 時間に数回（10・20・40 分…）である。
読みは 1 巡回（1 分）に 6 回が上限なので（世代を多く探すときも同じ）、どんな場合も 1 時間に 360 回を超えない。
読みが失敗する間は、1 巡回に 1 回で止め、target ごとに 10 分から倍々で間をあけるので、20 target でも初めの 1 時間で 60 回ほど、以後は減る。
ADR 0014 の 273 回と合わせて **640 回以下**、installation の上限（1 時間 5,000 回）の 13% に収まる。ふだんは 1 時間に数回しか増えない。

## Consequences

- 一度頼んで終わった発見も、状況が変われば、変わらなくても 7 日ごとに頼み直される。vuln-responder が同じ判断を返し続けても、
  その頼み直しは 1 target につき 7 日に 1 回である
- 失敗し続ける target は、1 日に 1 回は頼み直される。vuln-responder が止まっていても、戻れば集計役の次の一巡で取り戻す
- branch の名前が target で決まるので、context を失っても同じ branch に積まれ、PR が二重にできない。マージ済み・閉じた PR の branch には積まない
- 初めて見てから 7 日を過ぎた Critical も頼む。導入時からあった発見（初めて見た時刻が 0）も頼む
- 誰の番かの判断は、PR の結び付け（ADR 0014）と VEX の当て方（ADR 0004）に頼る。PR に名前や ID を書かない直し方は結び付かず、
  `responder` の番に見えて頼み直されることがある。vuln-responder の側で同じ branch の PR を開いていれば、順 5 で止まる
- 本番の image が替わってから新しい版のスキャンが 1 日出ないと、その発見は番の系列から消える。Trivy Operator が止まった場合は、
  集計役の側では検知できず、Trivy Operator の側の監視に任せる
- メトリクスの名前は契約 H で固定である。変えるときは fleet-infra の PrometheusRule と同時に直す

## 関連 ADR

- [[0004-applying-openvex-annotations]]
- [[0005-metrics-contract]]
- [[0006-weekly-digest-and-durable-state]]
- [[0009-requesting-triage-from-vuln-responder]]
- [[0011-requesting-version-bumps-when-a-stage-advances]]
- [[0012-releasing-vuln-responder-fixes-on-merge]]
- [[0014-two-axes-of-remediation-and-linked-pull-requests]]
- [[0015-json-api-contract]]
