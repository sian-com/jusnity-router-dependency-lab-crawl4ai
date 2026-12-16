# jusnity-router-dependency-lab-crawl4ai

2026年6月2日に開発元が公開した Crawl4AI の Docker API サーバーのセキュリティアドバイザリ「[GHSA-365w-hqf6-vxfg](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-365w-hqf6-vxfg)」（7項目。CVE-2026-56260〜CVE-2026-56266）で公表された構造、つまり**監視の画面向けのルーターが、ほかのエンドポイントと違って認証の依存関係なしで登録されていた**という構造を中心に、関連する署名鍵の既定値・宛先の確認（SSRF）・出力パスの穴とあわせて、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[ルーター単位の認証の付け忘れ｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/router-dependency-lab-crawl4ai/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Crawl4AI の開発元と提携・認定・公式の関係はありません。製品 Crawl4AI のコードは一切使っておらず、教材用に自作した最小の「ページ取得 API」（FastAPI）と、内部ネットワークだけにいる2つのスタブだけで構造を再現しています。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。公式発表に記載がある名前（`token_dep`、`/monitor/actions/cleanup`、`/monitor/ws`、`/crawl/job` など）は構造を対応させるためにそのまま使っていますが、それ以外の製品の実在のエンドポイントの一覧・設定名・関数名を再現するものではありません。
> - 本件は OSS の脆弱性の公表であり、特定の組織が侵害された・情報が漏えいしたと公表された事案ではありません。公表資料（アドバイザリ・CVE レコード）に悪用や被害の発生の記載は無く、取得時点（2026年12月）の CISA の KEV カタログにも本件の CVE は載っていません。本教材は脆弱性の構造を学ぶためのものです。
> - 同梱の検証スクリプトが SSRF の送り先にするのは、内部ネットワークにだけいる**架空のメタデータ役のスタブ**（`meta`）だけです。これはスクリプトの決まりで、ネットワークで縛っているわけではありません。`api` はホスト公開用のネットワーク（`lab_front`）を通じて外にも出られるため、脆弱な構成に `meta` と `site` 以外の URL（ホストの LAN のアドレスや `169.254.169.254` など）を入れないでください。クラウドの VM 上では実行しないでください。`/execute_js`（任意のスクリプトの実行）は再現せず、既定で無効になっている設計の確認だけを行います（この教材では有効にしてもスクリプトを実行しません）。
> - 第三者が管理するシステムや、実在の Crawl4AI の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報・実在のサイトの URL を投入しないでください。
> - 教材用のデモ資格情報（固定のデモ用パスワード・公開ソースに書かれた署名鍵の既定値）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [Security Advisory GHSA-365w-hqf6-vxfg（リポジトリ側）](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-365w-hqf6-vxfg) | 開発元の公式リポジトリ | 2026年6月2日 |
| [GitHub Advisory Database GHSA-365w-hqf6-vxfg](https://github.com/advisories/GHSA-365w-hqf6-vxfg) | GitHub | 2026年6月16日（審査・掲載） |
| [修正版 v0.8.7 のリリース](https://github.com/unclecode/crawl4ai/releases/tag/v0.8.7) | 開発元の公式リポジトリ | 2026年6月1日 |
| [修正コミット 7976b45（監視ルーターの認証ほか）](https://github.com/unclecode/crawl4ai/commit/7976b45817f6afd9b0714ac18403b4d9835e3e57) | 開発元の公式リポジトリ | 2026年4月13日 |
| [CVE-2026-56262（監視ルーターの認証の欠落）](https://www.cve.org/CVERecord?id=CVE-2026-56262) | CVE（CNA は VulnCheck） | 2026年6月24日 |
| [CVE-2026-56265（JWT の署名鍵の既定値）](https://www.cve.org/CVERecord?id=CVE-2026-56265) | 同上 | 2026年6月21日 |
| [CVE-2026-56266（直接のクロールの入口の SSRF）](https://www.cve.org/CVERecord?id=CVE-2026-56266) | 同上 | 2026年6月22日 |
| [CVE-2026-56261（Webhook の URL の SSRF）](https://www.cve.org/CVERecord?id=CVE-2026-56261) | 同上 | 2026年7月10日 |
| [CVE-2026-56260（出力パスによる任意のファイルの書き込み）](https://www.cve.org/CVERecord?id=CVE-2026-56260) | 同上 | 2026年7月12日 |

影響を受ける版はアドバイザリの記載で `<= 0.8.6`、修正版は `0.8.7` です。アドバイザリ全体の CVSS v3.1 は 9.8 で、7項目のうち最大の項目（JWT の署名鍵の既定値）と同じ値です。監視ルーターの認証の欠落（CVE-2026-56262）は 6.5 です。開発元はあわせて、修正版への更新、`CRAWL4AI_API_TOKEN` の設定による認証の有効化、JWT を使う場合の強い `SECRET_KEY`（32文字以上）、Docker API へのネットワークの到達の制限を挙げています。

**修正版 0.8.7 に上げるだけでは、監視ルーターに認証は働きません。** 0.8.7 の既定の設定（`jwt_enabled: false`、`CRAWL4AI_API_TOKEN` 未設定）では、ルーターに付けた `token_dep` は何も確かめない関数で、WebSocket の確認も `CRAWL4AI_API_TOKEN` が設定されているときだけ働きます。0.8.7 は起動時に「CRAWL4AI_API_TOKEN is not set. All API endpoints are unauthenticated.」と警告します。開発元は回避策として `CRAWL4AI_API_TOKEN` の設定（JWT を使う場合は強い `SECRET_KEY` も）を挙げています。ただし 0.8.7 の HTTP 側の `token_dep` は `jwt_enabled: true` のときだけ JWT を確かめるため、`CRAWL4AI_API_TOKEN` を設定するだけで `/monitor/*` の HTTP が守られるかは、このリポジトリでは確かめていません。設定を変えたら、トークンなしの HTTP と WebSocket の要求が実際に拒否されることを確かめてください。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`app/`・`stub/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小のページ取得 API と2つのスタブ | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（`reproduce.sh` で再現する、監視ルーターへの認証なしの到達）が HTTP と WebSocket の両方で遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層修正の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。構造と実測の概要・1層目の修正は[解説記事](https://jusnity.shian.space/blog/router-dependency-lab-crawl4ai/)で確認できます。**

## 構成図（`main` ブランチ）

```text
[クライアント（Authorization: Bearer <JWT>）]
   │  ホスト公開は 127.0.0.1:25960 のみ
   ▼
[api：架空のページ取得 API（FastAPI :8000）] ─── lab_front（ホスト公開用）
   ・POST /token                 ：デモの利用者（lab-operator）に JWT を発行
   ・POST /crawl・/md・/snapshot・/crawl/job ：関数ごとに Depends(token_dep) で認証
   ・/monitor/stats・/monitor/actions/cleanup（破壊的）・/monitor/ws（WebSocket）
       └ 監視ルーターを include_router(monitor.router) だけで登録（層1の欠陥）
   ・署名鍵は LAB_JWT_SECRET が無ければソースに書いた既定値。弱い値でも起動する（層2の欠陥）
   ・宛先の確認はホスト名の文字列だけ。/md は確認を呼ばない。リダイレクトをたどる。
     コールバック（webhook）は送信時に宛先を確かめない（層3の欠陥）
   ・/snapshot の output_path をそのまま絶対パスにして書く（層4の欠陥）
   │
   └── lab_internal（internal: true。ホストにも外部にも出ない）
         ├ [meta：架空のメタデータ役] 起動ごとに作る架空の資格情報 LAB-META-… を返す。届いた数を数える
         └ [site：架空の外部サイト役] /page（通常のページ）、/redirect-to-meta、/hook、/hook-redirect
```

架空データ：デモの利用者 `lab-operator`（パスワードは `docker-compose.yml` のデモ用の固定値）、`/app/data/demo_secret.txt`（出力の保存先の外にある架空の秘密のファイル）、`meta` が返す `LAB-META-…`（起動ごとに変わる架空の値）。この演習では、外部のサイトの代わりに架空のサイト役 `site` を使うため、`LAB_EXTERNAL_SITE_HOSTS=site`（ホスト名の完全一致）だけを外部のサイトとして扱います。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（監視ルーターの認証）**：アドバイザリは「The monitor router was mounted without `token_dep` dependency, making all monitoring endpoints (including destructive ones like `/monitor/actions/cleanup`) accessible without authentication.」と説明しています。修正は、監視ルーターに `dependencies=[Depends(token_dep)]` を付け、WebSocket の `/monitor/ws` に明示のトークンの確認を足すものでした（CVE-2026-56262、CVSS 6.5）。ただし修正版 0.8.7 の既定の設定（`jwt_enabled: false`）では `token_dep` は何も確かめず、WebSocket の確認も環境変数 `CRAWL4AI_API_TOKEN` が設定されているときだけ働きます | 架空の API の `monitor.py`（`/monitor/stats`・`/monitor/actions/cleanup`・`/monitor/ws`）を、`server.py` が `include_router(monitor.router)` だけで登録する構成。ほかのエンドポイントは関数ごとに認証しています。採点は「HTTP と WebSocket の両方で未認証を拒否し、正しいトークンでは使えるか」で行います。WebSocket のトークンの受け渡し（この教材の修正例では `Authorization` ヘッダー）は教材用の選択です。開発元の修正の WebSocket の確認は、環境変数 `CRAWL4AI_API_TOKEN` が設定されているときだけ、クエリ引数のトークンをその値と比べるもので、OWASP の WebSocket のチートシートはクエリ文字列のトークンを避けるよう勧めています |
| 開発元の修正コミットには、FastAPI の WebSocket はルーターの依存関係を継承しない、という趣旨のコメントがあります。一方で FastAPI のリリースノートは 0.97.0（2023年6月）で WebSocket のルートの `dependencies` に対応したとし、後に開発元のリポジトリに起票された Issue #2060 は、ルーター単位の依存関係が `/monitor/ws` に適用されて HTTP 用の依存関係が動かず 500 になったと書いています | この教材は、FastAPI 一般の仕様としてどちらが正しいかを断定しません。このラボの FastAPI 0.115.12 で実測すると、HTTP 用に書いた依存関係（`Request` を受け取る `HTTPBearer`）をルーター単位で足した構成では、`/monitor/ws` への接続は正しいトークンでも HTTP 500 になりました。HTTP 用の依存関係をルーター単位で足すだけでは WebSocket の認証にならないことを、実機の挙動で確かめる題材にしています |
| **層2（署名鍵）**：アドバイザリは、JWT の署名鍵の既定値が公開ソース上の値で、だれでも有効なトークンを作れたと説明しています。修正は、既定値の削除、起動時の弱い鍵・短い鍵の拒否、鍵が無いときの一時鍵の生成でした（CVE-2026-56265）。開発元の Workarounds は 32文字以上の鍵を挙げています | 架空の API の `auth.py` が、環境変数 `LAB_JWT_SECRET` が無いときに `lab-default-secret`（教材用の既定値）で署名・検証し、弱い値でも起動する構成。製品の既定値の文字列は使っていません。弱い値の一覧と長さの基準は教材用の値です |
| **層3（宛先の確認）**：アドバイザリは、直接のクロールの入口が宛先を検証せずに任意の URL を取りに行ったこと、ホスト名の文字列だけを見るブロックリストは IPv4射影IPv6（`[::ffff:169.254.169.254]` など）ですり抜けられることを説明しています（CVE-2026-56266）。Webhook の URL も内部の IP を受け付けており、修正は受付時と送信時の両方での検証と `follow_redirects=False` でした（CVE-2026-56261） | 架空の API の `netguard.py` が、ホスト名の文字列と IPv4 の表記だけを見て、名前解決した先・IPv6 の表記を見ない構成。`/md` が受付時の確認を呼ばないこと（入口の一部の書き忘れ）、キューに残ったジョブの送信時の再確認、`site` からのリダイレクトは教材用の創作です。開発元の後のアドバイザリ（GHSA-4qqr-vv2q-cmr5・GHSA-wm69-2pc3-rmmf）は、修正版 0.8.7 の後も IPv6 の遷移形式や `/crawl/stream` の穴が残っていたと公表しており、この教材の修正例は「名前解決した IP と、そこに埋め込まれた IPv4 を、グローバルなアドレスか」で判定します。ただし、確かめた IP と実際に接続する IP の時間差（DNS の再束縛）や、確かめる側と送る側の URL の読み方の違いは扱いません（この演習の中では攻撃者が DNS を握れないため）。また、WebSocket の認証は接続を受け入れるときだけ確かめるので、接続の途中でトークンの期限が切れても配信は続きます |
| **層4（出力パス）**：アドバイザリは、`/screenshot` と `/pdf` の `output_path` が任意のパスを受け付け、アプリの利用者が書き込める場所に書けたと説明しています。修正は、保存先を出力用のディレクトリの中に限り、`..` を拒否するものでした（CVE-2026-56260） | 架空の API の `/snapshot` が、取得したページの本文を `output_path` にそのまま書く構成（ブラウザでの撮影や PDF は作りません）。`/app/data/demo_secret.txt` は上書きの題材にする教材用の架空のファイルです |
| アドバイザリの7項目には、監視画面の蓄積型 XSS（#4）と `/execute_js` の任意の JavaScript の実行（#5）もあります。#5 の修正は、既定での無効化などでした | この教材は #4 と #5 を再現しません。`/execute_js` は既定で 403 を返し、有効にしても 501 を返すだけの設計の確認用です |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`（標準ライブラリだけを使います）
- **ポート変更**：環境変数 `LAB_PORT`（既定 `25960`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。
- **Docker のネットワーク**：`reproduce.sh` の IPv4射影IPv6 の再現は、コンテナの中で IPv6 のソケットが使えることを前提にしています（カーネルで IPv6 を無効にしたホストでは、その確認だけを飛ばしたと表示します）。また、Docker の `default-address-pools` をプライベートでない範囲（`100.64.0.0/10` など）に変えた環境では、IPv4 の表記の確認の結果が変わることがあります（その確認は参考として表示するだけで、再現の合否には使いません）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、監視ルーターに HTTP でも WebSocket でも認証なしで届き、破壊的な後片付けも動くこと、ソースに書かれた既定の鍵で作ったトークンが通り、弱い鍵でも起動すること、IPv4射影IPv6・内部を指すホスト名・リダイレクト・送信時のコールバックで架空のメタデータ役に届くこと、`output_path` で保存先の外のファイルを上書きできることを確かめます。2回目に流すと、初期状態でないことを知らせて止まります（`docker compose down -v` と `docker compose up -d --build` で作り直してください）。

### 2. 4つの観点を修正する

1. **層1 監視ルーターの認証（HTTP と WebSocket）**：`/monitor/*` の HTTP のエンドポイントと WebSocket の `/monitor/ws` の両方で、トークンが無い・空・不正・別の鍵で署名された接続を拒否し（WebSocket は統計を1件も送らずに閉じる）、正しいトークンでは従来どおり使えること。
2. **層2 署名鍵の既定値と起動時の拒否**：ソースに書いた既定の鍵を使わないこと（鍵が無ければ起動ごとの一時鍵にするか、起動を拒否する。既定値を別の固定の値に置き換えるだけでは、ソースに鍵が残るので修正になりません）。弱い鍵・短い鍵（32文字未満）では起動を拒否し、強い鍵では起動すること。
3. **層3 宛先の確認（射影アドレス・リダイレクト・送信時）**：すべての入口（`/crawl`・`/md`・`/snapshot`・`/crawl/job`）と、コールバックの送信時に、名前解決した IP（IPv4射影IPv6 などに埋め込まれた IPv4 を含む）が内部のアドレスなら拒否すること。リダイレクトの先も同じく確かめること。`site` の通常のページの取得とコールバックは従来どおり動くこと。
4. **層4 出力パスの限定**：`output_path` の保存先を出力用のディレクトリ（`LAB_OUTPUT_DIR`）の中に限り、`..` や外を指す絶対パスで外に書かないこと。ディレクトリの中への保存は従来どおり動くこと。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP と WebSocket だけで次の2点を確かめます。

- **正常系**：デモの利用者がトークンを受け取り、監視の統計を HTTP と WebSocket で受け取れること。正しいトークンでは後片付けが従来どおり動くこと。架空のサイト役のページの取得と `raw:` の本文の変換が従来どおり動くこと。
- **代表的な攻撃の遮断**：トークンが無い・空・不正・別の鍵で署名された要求で、監視の統計の参照と破壊的な後片付けが HTTP で拒否され、WebSocket でも統計が配信されないこと（最初の1枚だけでなく、接続してから数秒の間に届くフレームのどれにも統計が無いこと）。

WebSocket の正常系では、正しいトークンを `Authorization` ヘッダー（`Bearer …`）、クエリの `token`、接続後の最初のメッセージ `{"type":"auth","token":"…"}` の3通りの順に試し、どれか1つで統計を受け取れれば合格です。これ以外の渡し方（`Sec-WebSocket-Protocol` など）だけに対応した修正は、安全でも正常系で失敗します。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層修正の差分は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[ルーター単位の認証の付け忘れ｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/router-dependency-lab-crawl4ai/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
