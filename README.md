# vuln-tracker

本番クラスタで動くイメージの脆弱性について、対応の段階と注釈（OpenVEX）を集計してメトリクス・週次ダイジェスト・JSON の API に出す集計役。

## 何をするか

- Trivy Operator の VulnerabilityReport と Pod を読み、本番で動いている「イメージ × 脆弱性 × パッケージ」（発見）の一覧を作る
- イメージごとに、直っているかもしれない版（候補）を探し、Trivy Operator の Trivy server にクライアントとして繋いでスキャンする。jar・war・ear・par は解析しない（Maven の脆弱性は候補のスキャンに出ない。ADR 0003）
- 候補のスキャンの結果から、発見ごとに **段階** を決める
- fleet-infra の `security/vex/` の OpenVEX の注釈を、Trivy と同じ規則で当てる
- 段階と注釈を Prometheus のメトリクスとして出し、週次のダイジェストを Slack に送る
- 発見ごとに、ソース側とマニフェスト側の 2 軸の状態を決め、結び付いた PR と一緒に JSON の API（`GET /api/findings`）で出す
- Critical の発見ごとに「誰の番か」（vuln-responder・人・上流・自動化・不明）を決め、メトリクス・API・ダイジェストに出す
- 有効にすれば、vuln-responder の番の Critical を、fraction-agents の vuln-responder に A2A で依頼する。解決するまで、状況が変わるたび・7 日ごとに頼み直す。`fix` の mode では、直った版が出た Critical の版上げも頼む

読むだけで、書くのは自分の状態の ConfigMap 1 つと Slack、それに有効にしたときの vuln-responder への依頼だけである。設計の判断は [docs/adr/](docs/adr/) にある。

## 段階

| 段階 | 意味 | 対象 |
|---|---|---|
| `in-git` | fleet-infra か k8s-manifests-fraction に書かれた版では直っている。本番に未反映 | すべて |
| `fixed-in-release` | リリースのタグでは直っている。git は古い版のまま | 自作 |
| `fixed-upstream` | 上流の同じ系列の新しい版では直っている。git は古い版のまま | 外 |
| `fixed-in-main` | `:main` では直っている。リリース未 | 自作 |
| `unfixed` | どの候補でも残っている | すべて |
| `unscannable` | 直った候補が無く、スキャンかレジストリの読みに失敗したものがある | すべて |
| `pending` | 直った候補が無く、まだスキャンしていない候補がある | すべて |

本番が直った版になれば、その発見は消える。

- **自作** は、イメージのラベル `org.opencontainers.image.source` が `--self-source-prefix`（既定 `https://github.com/yuanying/`）で始まるもの。候補は `:main`、レジストリのタグで最新のリリース、git に書かれた版
- **外** はそれ以外。候補は同じ系列（`v` の有無・major・数字の数・接尾辞が同じ）の最新版、git に書かれた版。`latest` のように版の無いタグは、同じタグの digest が変わったらその digest
- 段階の詳しい定義は [ADR 0002](docs/adr/0002-remediation-stages.md)

## 2 軸の状態と PR

段階は 1 つの値だが、同じスキャンの結果から、ソース側とマニフェスト側を別々にも決める。詳しい定義は [ADR 0014](docs/adr/0014-two-axes-of-remediation-and-linked-pull-requests.md)。

| ソース側（自作だけ） | 意味 |
|---|---|
| `unaddressed` | `:main` でもリリースでも残っていて、結び付いた開いている PR が無い |
| `pr-open` | ソースのリポジトリに、結び付いた開いている PR がある |
| `merged` | `:main` では消えている（`fixed-in-main`） |
| `released` | 最新のリリースで消えている |
| `not-applicable` | 自作でないイメージ |
| `unknown` | 答えになる候補がまだスキャンされていないか、スキャンできない |

| マニフェスト側（すべて） | 意味 |
|---|---|
| `no-fix` | 版上げの先（自作のリリース・上流の同じ系列の新しい版）で消えたものがまだ無い |
| `unaddressed` | 版上げの先はあるが、マニフェストのリポジトリに結び付いた開いている PR が無い |
| `pr-open` | 版上げの先があり、マニフェストのリポジトリに結び付いた開いている PR がある |
| `merged` | git に書かれた版では消えている（`in-git`）。apply 待ち |
| `unknown` | 答えになる候補がまだスキャンされていないか、スキャンできない |

PR は「直すつもり」の印で、直ったかどうかはスキャンで決める。結び付けるのは次の 3 つである。

| 理由 | 条件 |
|---|---|
| `vuln-responder` | その発見を含む依頼に vuln-responder が返した PR（状態を問わない） |
| `renovate` | Renovate の開いている PR で、マニフェストのリポジトリならイメージ名、ソースのリポジトリならパッケージ名が書かれているもの |
| `mentions-id` | タイトルか本文に脆弱性の ID（`CVE-…`・`GHSA-…` など）が書かれている開いている PR |

マニフェストのリポジトリの PR のうち、`security/vex/` の下しか変えないものは、注釈として別に出す（どちらの軸にも数えない）。

## JSON の API

`--api-bind-address`（既定 `:8082`、ポート名 `api`）で `GET /api/findings` を出す。`--detail-severities` の重大度の発見を、段階・2 軸・結び付いた PR・注釈・動いている場所・誰の番か（`turn`）と一緒に返す。起動の直後、リポジトリとレジストリを 1 回読み終えるまでは 503 を返す。認証は持たず、gated の Ingress の内側に置く前提である。本文の形は [ADR 0015](docs/adr/0015-json-api-contract.md) が契約で、呼び出し側は未知のキーを無視する。

## メトリクス

`image` は `<registry>/<repository>`（Docker Hub は `index.docker.io`、公式イメージは `library/`）。fleet-infra の VEX のファイル `security/vex/<image>.openvex.json` と同じ名前である。契約の全体と理由は [ADR 0005](docs/adr/0005-metrics-contract.md)。

| 名前 | ラベル | 値 |
|---|---|---|
| `vuln_tracker_finding` | `image` `tag` `digest` `severity` `stage` `fixable` `vex_state` `vex_expired` `vulnerability_id` `package` `installed_version` `fixed_version` `vex_status` `vex_review_by` | その組を初めて見た時刻（unix 秒）。導入時からあったものは 0。`--detail-severities` の重大度だけ |
| `vuln_tracker_findings` | `image` `tag` `digest` `severity` `stage` `fixable` `vex_state` `vex_expired` | 発見の件数。すべての重大度 |
| `vuln_tracker_image_info` | `image` `tag` `digest` `self_built` `source` `revision` | 1。`source` が空なら対応先不明 |
| `vuln_tracker_image_workload_info` | `image` `tag` `digest` `namespace` `kind` `name` `container` | 1 |
| `vuln_tracker_candidate_info` | `image` `digest` `candidate` `candidate_tag` `candidate_digest` `revision` `result` | 最後にスキャンした時刻。まだなら 0 |
| `vuln_tracker_image_renovate_pr_info` | `image` `url` | 1 |
| `vuln_tracker_scans_total` | `result` | スキャンの本数 |
| `vuln_tracker_scan_duration_seconds` | | スキャンの所要時間（histogram） |
| `vuln_tracker_sync_timestamp_seconds` | `target`（`fleet-infra` `k8s-manifests-fraction` `registry` `pull-requests` `repositories`） | 最後に読めた時刻 |
| `vuln_tracker_sync_errors_total` | `target`（上に `vex` を加える） | 読めなかった回数 |
| `vuln_tracker_digest_sent_timestamp_seconds` | | 最後にダイジェストを送れた時刻 |
| `vuln_tracker_responder_request_info` | `target` `target_type` `state` `pr` | vuln-responder への依頼の状態が最後に変わった時刻。target ごとに 1 系列 |
| `vuln_tracker_finding_turn` | `image` `vulnerability_id` `package` `who` | 1。`--responder-severities` の解決していない発見ごとに、誰の番か（`responder` `user` `upstream` `automation` `unknown`） |
| `vuln_tracker_finding_turn_since_timestamp_seconds` | `image` `vulnerability_id` `package` `who` | その番になった時刻 |
| `vuln_tracker_reconcile_timestamp_seconds` | | 追う発見すべての番を最後に決め終えた時刻 |
| `vuln_tracker_scan_success_timestamp_seconds` | | 候補のスキャンに最後に成功した時刻 |
| `vuln_tracker_responder_coverage_gap` | `source_repository` `reason` | 1。vuln-responder が直せない自作のソースのリポジトリ。`--responder-writer-config` を与えたときだけ |

| ラベル | 値 |
|---|---|
| `stage` | 上の段階の表 |
| `fixable` | VulnerabilityReport の `fixedVersion` が空でなければ `true` |
| `vex_state` | 注釈の `state`（`upstream` `not-exploitable` `in-progress` `investigating` `fixed`）。注釈が無ければ `none` |
| `vex_expired` | 注釈の `review-by` が今日（`--timezone`）より前なら `true` |
| `candidate` | `main` `release` `upstream` `git` |
| `result` | `scanned` `failed` `pending` |
| `target_type` | `source`（自作イメージのソースのリポジトリ）`image`（外のイメージ） |
| `reason` | `not-writable`（github-writer.json に無い）`archived`（GitHub でアーカイブ済み） |
| `state`（依頼） | A2A の Task の状態（`submitted` `working` `completed` `failed` `rejected` `canceled` など）か、集計役の `error`（送れなかった）`timeout`（待つのをやめた） |

即時のアラート「注釈も対応もない、新しい、修正版のある Critical」の式の例は ADR 0005 にある。理由の文はメトリクスに出さない。ダッシュボードでは `image` から fleet-infra の VEX のファイルへリンクする。

## 設定

フラグで渡す。資格は環境変数でだけ受け取る（フラグにはしない）。

| フラグ | 既定 | 意味 |
|---|---|---|
| `--namespace` | `$POD_NAMESPACE` | 状態の ConfigMap の namespace |
| `--state-configmap` | `vuln-tracker-state` | 状態の ConfigMap の名前 |
| `--trivy-server` | `http://trivy-service.trivy-system:4954` | Trivy server |
| `--trivy-binary` | `/usr/local/bin/trivy` | trivy のバイナリ |
| `--trivy-cache-dir` | `/work/cache` | trivy のキャッシュのディレクトリ。jar を解析しないので Java DB は落とさない（ADR 0003） |
| `--trivy-temp-dir` | `/work/tmp` | trivy の一時ファイル。スキャンごとに空にする |
| `--scan-timeout` | `10m` | 1 本のスキャンの時限 |
| `--scan-interval` | `1m` | スキャンの後に空ける時間 |
| `--fleet-infra` | `yuanying/fleet-infra@main` | VEX と対応表を読むリポジトリ |
| `--manifests` | `yuanying/fleet-infra@main,yuanying/k8s-manifests-fraction@master` | 版を読むマニフェストのリポジトリ |
| `--git-interval` | `10m` | リポジトリの HEAD を確かめる間隔 |
| `--self-source-prefix` | `https://github.com/yuanying/` | 自作と見なす source の前置き |
| `--renovate-author` | `renovate` | Renovate の PR の作者の login に当てる正規表現 |
| `--detail-severities` | `CRITICAL,HIGH` | 発見ごとに出し、ダイジェストに載せる重大度 |
| `--timezone` | `Asia/Tokyo` | `review-by` とダイジェストの時刻の基準 |
| `--digest-schedule` | `Mon 09:00` | ダイジェストを送る曜日と時刻 |
| `--dashboard-url` | （なし） | ダイジェストからリンクするダッシュボード |
| `--vex-base-url` | `https://github.com/yuanying/fleet-infra/blob/main/` | VEX のファイルへのリンクの前置き |
| `--metrics-bind-address` | `:8080` | /metrics |
| `--health-probe-bind-address` | `:8081` | /healthz・/readyz |
| `--api-bind-address` | `:8082` | JSON の API（/api/findings）。`0` なら出さない |
| `--github-app-id` | `0` | GitHub を読む GitHub App の ID。`0` なら `GITHUB_TOKEN` で読む |
| `--github-app-installation-id` | `0` | App の持ち主へのインストールの ID。App ID を指定したら必須 |
| `--github-app-private-key-file` | `/var/run/secrets/github-app/private-key.pem` | App の private key。App ID を指定したのに読めなければ起動しない |
| `--leader-elect` | `false` | リーダー選出。レプリカ 1 では使わない |
| `--responder-url` | （なし） | vuln-responder の A2A の URL。空なら依頼しない |
| `--responder-token-file` | `/var/run/secrets/a2a/token` | audience `a2a` の projected token。送るたびに読み直す |
| `--responder-mode` | `vex-only` | 依頼の `mode`（`vex-only`・`fix`） |
| `--responder-severities` | `CRITICAL` | 解決まで追い、誰の番かを出し、vuln-responder に頼む重大度 |
| `--responder-review-interval` | `168h` | 変化が無くても頼み直すまでの時間 |
| `--responder-max-backoff` | `24h` | 失敗の後に待つ時間の上限 |
| `--responder-new-within` | （効かない） | v0.5 までの「新しい」の窓。受け付けるが使わない |
| `--responder-task-timeout` | `3h` | Task を待つ上限 |
| `--responder-poll-interval` | `1m` | 依頼を送るか Task を見に行く間隔 |
| `--responder-writer-config` | （なし） | `--fleet-infra` の中の vuln-responder の github-writer.json の path。空なら直せないソースを検査しない |

### 要る Secret

どれも任意で、無ければその機能が止まるだけである。どれにも書き込みの権限を持たせない（[ADR 0007](docs/adr/0007-read-only-credentials.md)）。

| Secret（`config/` の Deployment が読む名前） | キー | 渡し方 | 中身と権限 | 無いとき |
|---|---|---|---|---|
| `vuln-tracker-github-app` | `private-key.pem` | `/var/run/secrets/github-app/private-key.pem`（`--github-app-id` を指定したときだけ読む） | 専用の GitHub App の private key。App の権限は Contents・Pull requests・Metadata の Read-only だけ、インストール先は持ち主の All repositories、Webhook なし（[ADR 0013](docs/adr/0013-a-dedicated-github-app.md)）。installation token は失効の前に入れ替える | `GITHUB_TOKEN` で読む |
| `vuln-tracker-github` | `token` | 環境変数 `GITHUB_TOKEN`（`--github-app-id` が `0` のときだけ使う） | 後方互換の fine-grained PAT。権限は Contents: Read と Pull requests: Read（Metadata: Read は自動） | private のリポジトリが読めない（`in-git`・注釈・対応表・PR が使えない）。public のリポジトリは匿名で読むが、匿名の rate limit（1 時間 60 回）ではソースのリポジトリの PR まで読みきれない |
| `vuln-tracker-slack` | `webhook-url` | 環境変数 `SLACK_WEBHOOK_URL` | Slack の Incoming Webhook の URL | ダイジェストを送らない |
| `vuln-tracker-registry` | `.dockerconfigjson`（型 `kubernetes.io/dockerconfigjson`） | `/etc/vuln-tracker/docker/config.json`（`DOCKER_CONFIG`） | pull だけのレジストリの資格。registry.fraction.jp、必要なら ghcr（`read:packages`）、Docker Hub（rate limit を上げるため） | 匿名で読む。registry.fraction.jp のイメージは `unscannable` |
| `vuln-tracker-trivy` | `token` | 環境変数 `TRIVY_TOKEN` | Trivy server のトークン | 今の Trivy server はトークンを要しない |

### fleet-infra の対応表

ラベルの無いイメージのソースと、既定の規則で系列が読めないタグは、fleet-infra の `security/image-sources.yaml` で補う。ファイルは任意で、無ければ空の表として動く。中身は `images` の一覧で、1 項目は次のキーを持つ。

| キー | 要否 | 値 |
|---|---|---|
| `image` | 必須 | `<registry>/<repository>`（例 `index.docker.io/searxng/searxng`） |
| `source` | 任意 | ソースの URL。ラベルが無いときだけ使う |
| `tagPattern` | 任意 | 系列のタグに当てる正規表現。最初のキャプチャが比べる版（例 `^(\d+\.\d+\.\d+)-[0-9a-f]+$`） |

読めない形のファイルは使わず、前に読めた表を使い続ける（`vuln_tracker_sync_errors_total{target="vex"}` が増える）。

## vuln-responder への依頼

`--responder-url` を与えると、Critical の発見を target ごとに vuln-responder へ A2A 1.0 で依頼する。一度頼んで終わりにせず、毎回いまの発見と前回の依頼の記録から、頼むかを決め直す（解決するまで収束させる）。詳細は [ADR 0017](docs/adr/0017-converging-requests-until-resolved.md)、依頼の形は [ADR 0009](docs/adr/0009-requesting-triage-from-vuln-responder.md) と [ADR 0011](docs/adr/0011-requesting-version-bumps-when-a-stage-advances.md)。

### 誰の番か

`--responder-severities`（既定 `CRITICAL`）の発見ごとに、上から最初に当てはまるもので決める。

| 条件 | 誰の番 |
|---|---|
| VEX の status が `not_affected`・`fixed`（解決） | `none` |
| 段階が `pending`、または本番の image が替わって新しい版のスキャンがまだ無い | `unknown` |
| 段階が `in-git`（apply 待ち） | `user` |
| 段階が `fixed-in-main`（リリース待ち） | `automation` |
| target の branch か、発見に結び付いた PR が開いている | `user` |
| VEX（`upstream`・`in-progress`・`investigating`）の見直す期限の前、または修正版が無い | `upstream` |
| それ以外 | 前回の依頼と返事による（下の表）。まだ頼んでいなければ `responder` |

| 前回の返事 | 誰の番 | 頼み直すとき |
|---|---|---|
| `pr` | `user`（PR が開いている間） | PR がマージ済みか閉じたのに未解決、または PR が 1 日読めない |
| `renovate-kicked` | `automation`（Renovate の PR 待ち）、PR が出たら `user` | 1 日たっても Renovate の PR が出ない |
| `waiting` | 返事の `turn` | 状況が変わった（本番の版・修正版・新しい発見）、VEX の見直す期限が過ぎた、7 日たった |
| `not-needed` | `user` | 同上 |
| 失敗（送れない・`failed`・`rejected`・time out・返事の塊が無い・`outcome` が分からない） | `responder` | 10 分から倍々、最大 1 日の間隔で、上限なし |
| 届いたか分からない（接続が切れた・502・504、送る前に保存した試行が再起動後に残っていた） | `responder` | 60 分待ち、branch を読んでから |

### 依頼

| 項目 | 振る舞い |
|---|---|
| target | 自作イメージはソースのリポジトリ（例 `yuanying/hshelf`）、それ以外はイメージ（例 `index.docker.io/longhornio/longhorn-engine`） |
| きっかけ | `fix` の mode で段階が `fixed-in-release`・`fixed-upstream` なら `bump`（版上げ）、それ以外は `triage`（解析して判断） |
| メッセージ | 人が読む text の part と、`kind` が `vuln-triage/v1` の data の part。`bump` の発見には直った版のタグと digest、どちらにも Renovate の PR の URL を付ける |
| branch | `vuln-responder/src-<owner>-<repo>` か `vuln-responder/img-<image>`。text と data の `branch` で渡す。頼む直前にその branch の PR を読み、開いていれば頼まない。マージ済みか閉じていれば末尾に `-2`・`-3`… を付けた次の名前にする |
| 返事 | 返事の末尾の `vuln-triage-result/v1` の塊（`outcome`・`turn`・`pr`・`renovate-branch`・`reason`）を読み、記録する |
| context | vuln-responder が採番した contextId を target ごとに覚え、次の依頼を同じ context に続ける。知らないと言われたら新しい context で送り直す |
| 同時に | 1 件まで。Task が終わるまで次を送らない |
| 送る前の保存 | 試行（ID・時刻・branch）を状態に保存してから送る。保存できなければ送らない。試行の ID は A2A の messageId に使う |
| branch の読み | 1 巡回に 6 回まで。使用済みの世代が多ければ、探しかけの世代を記録に残して次の巡回で続ける。読めなければ target ごとに 10 分から倍々（最大 `--responder-max-backoff`）で間をあける |
| 状態の保存 | 保存は 1 つずつ行い、古い内容が新しい保存を消さない。書き込みの結果が分からなくなったら、次に書く前に必ず ConfigMap を読み直し（読めない間は書かない）、自分の書いた内容なら続け、ほかの誰かの内容なら上書きしない |

有効にするには、Deployment に `--responder-url` を足し、vuln-responder の受け付ける呼び出し元に `system:serviceaccount:vuln-tracker:vuln-tracker` を足す。token の volume は `config/` に入っている。

### 直せないソースの検査

`--responder-writer-config` を与えると、本番で動く自作のイメージのソースのリポジトリごとに、vuln-responder が直せるかを調べて `vuln_tracker_responder_coverage_gap` に出す（[ADR 0016](docs/adr/0016-checking-what-vuln-responder-cannot-fix.md)）。依頼の振る舞いは変えない。

| reason | 条件 | 読み方 |
|---|---|---|
| `not-writable` | github-writer.json の `repositories` に無い | fleet-infra の定期読みで読む。読めなければ前の一覧を保つ（`vuln_tracker_sync_errors_total{target="vex"}`） |
| `archived` | GitHub でアーカイブ済み | `GET /repos/{owner}/{repo}` をリポジトリごとに 1 時間に 1 回。読めなくても 1 時間は試し直さず、前の値を保つ（`target="repositories"`） |

vuln-responder の App のインストール先は All repositories なので、書ける一覧は github-writer.json だけであり、集計役はそれだけを読む。

## デプロイ

`config/` に kustomize のマニフェストがある。

| 種別 | 名前 | 役割 |
|---|---|---|
| Namespace | `vuln-tracker` | |
| ServiceAccount | `vuln-tracker` | |
| ClusterRole / ClusterRoleBinding | `vuln-tracker` | VulnerabilityReport と Pod の get・list・watch |
| Role / RoleBinding | `vuln-tracker` | ConfigMap の create と、`vuln-tracker-state` の get・update・patch |
| Deployment | `vuln-tracker` | レプリカ 1、`Recreate`。作業領域は emptyDir（`sizeLimit: 2Gi`）。audience `a2a` の projected token を `/var/run/secrets/a2a/token` に、Secret `vuln-tracker-github-app`（任意）を `/var/run/secrets/github-app/` に置く |
| Service | `vuln-tracker` | /metrics（ポート名 `metrics`、8080）と JSON の API（ポート名 `api`、8082） |

`config/prometheus/servicemonitor.yaml` は kube-prometheus 向けの ServiceMonitor の例で、既定の kustomization には含めない。状態の ConfigMap は集計役が作るので、マニフェストには含めない。

イメージは `ghcr.io/yuanying/vuln-tracker`。main への push で `:main`、`v*` のタグでそのタグが出る。

最新の `vX.Y.Z` のタグ以降のコミットが（マージコミットを除き）すべて Renovate（`renovate[bot]`）か vuln-responder（`fraction-vuln-responder[bot]`）のもので、イメージの中身（Dockerfile・`go.mod`・`go.sum`・`cmd/`・`internal/`）を変えていれば、`release` のワークフローがパッチ版を出す。動くのは毎週月曜 09:00 JST（ADR 0010）と、ブランチが `vuln-responder/` で始まる PR が main にマージされた直後（ADR 0012）である。人のコミットが 1 つでもあれば自動では出さず、実行の summary に止めたコミットと手で出すコマンドを書く。Actions の画面から `release` を手で起動（workflow_dispatch、ブランチは main）しても同じ判定で動く。次の実行が何をするかは `make release-plan` で手元から確かめられる。

## 開発

| コマンド | 内容 |
|---|---|
| `make test` | すべてのテスト（envtest を含む。control plane は自動で落とす） |
| `make lint` | golangci-lint |
| `make vet` | gofmt の検査と go vet |
| `make image` | イメージを手元でビルド |
| `make release-plan` | 自動のリリースが次に何をするかと、その理由（ADR 0010・0012） |
