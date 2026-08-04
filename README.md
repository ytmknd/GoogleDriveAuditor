# Google Drive Auditor

指定された Google 共有ドライブ、または指定ユーザーのマイドライブを、Google Workspace のドメイン全体の委任で監査する Web アプリです。

- ファイル／フォルダの全件インベントリと階層パス
- 共有ドライブのメンバー、役割、ポリシー設定
- 対象ユーザー所有のマイドライブ項目と、ファイル単位の共有先集計
- 一般公開、外部共有、ドメイン共有、古い資料、大容量・マクロ形式の検出
- Google ドキュメント、スプレッドシート、スライド、テキスト、画像、PDF の安全な本文プレビュー
- CSV／JSON 監査レポート
- 本文閲覧、ダウンロード、レポート出力、一時権限変更の操作証跡
- 限定アクセス フォルダを含む「完全監査」モード

認証情報と Google OAuth トークンはサーバー内だけで扱い、ブラウザには渡しません。監査結果はメモリ上に一定時間だけ保持し、ファイル本文は保存しません。

![監査レポート](artifacts/02-audit-report.png)

![マイドライブ監査レポート](artifacts/05-my-drive-report.png)

## 重要な権限仕様

Google Workspace 管理者が `useDomainAdminAccess=true` で行えるのは、組織内共有ドライブの検索と共有ドライブ自体の権限管理です。管理者であることだけでは、共有ドライブ内の全ファイル本文を自動的に閲覧できません。

本アプリは次の監査経路を明確に分けています。

| 対象／モード | Google Drive への変更 | カバレッジ |
|---|---:|---|
| 共有ドライブ／標準監査 | なし | 現在の監査者が閲覧できる範囲。限定アクセス フォルダの網羅性は保証されません。 |
| 共有ドライブ／完全監査 | 監査者を一時的に `organizer`（Manager）へ追加または昇格 | 限定アクセス フォルダを含む共有ドライブ全体 |
| ユーザーのマイドライブ | なし | 対象ユーザーとして読み取り専用で委任し、そのユーザーが所有するゴミ箱外の項目 |

Drive API の `user` コーパスには、本人所有だけでなく「共有アイテム」も含まれます。本アプリはマイドライブ監査で所有者条件を追加し、共有アイテムと共有ドライブ項目を混在させません。ここでいうマイドライブ監査の範囲は、UI 上の表示位置ではなく**対象ユーザーが所有する項目**です。

完全監査で変更した権限は、終了操作、設定した期限、サーバー終了、または次回起動時に削除／以前の役割へ復元します。既存権限を外部で変更したことを検知した場合は上書きせず、画面と操作証跡に解除失敗を残します。

> Manager 権限には Google 側で保証される短時間の有効期限を設定していません。プロセスが異常終了してサーバーが再起動されない場合、一時権限は残ります。監視と手動解除手順を必ず用意してください。

Google 公式資料: [ドメイン全体の委任](https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority)、[ファイル検索](https://developers.google.com/workspace/drive/api/guides/search-files)、[files.list](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/list)、[共有ドライブを管理者として管理](https://developers.google.com/workspace/drive/api/guides/manage-shareddrives#manage_shared_drives_as_domain_administrators)、[共有ドライブ対応](https://developers.google.com/workspace/drive/api/guides/enable-shareddrives)

## 必要環境

- Node.js 20 以上（開発・検証は Node.js 22）
- Google Workspace の特権管理者が管理する組織
- Google Drive API を有効化した Google Cloud プロジェクト
- ドメイン全体の委任を有効化した専用サービスアカウント
- `Drive とドキュメント` 管理者権限を持つ、委任先の専用 Workspace ユーザー

## Google Workspace の準備

1. Google Cloud Console で専用プロジェクトを作り、Google Drive API を有効化します。
2. 監査専用サービスアカウントを作成し、「Google Workspace ドメイン全体の委任」を有効化します。
3. サービスアカウントの詳細画面に表示される**数値の OAuth クライアント ID**を控えます。サービスアカウントのメールアドレスではありません。
4. Google 管理コンソールで `セキュリティ → アクセスとデータ管理 → API の制御 → ドメイン全体の委任`を開き、クライアント ID とスコープを登録します。

標準監査だけを許可する場合:

```text
https://www.googleapis.com/auth/drive.readonly
```

完全監査を許可する場合:

```text
https://www.googleapis.com/auth/drive.readonly, https://www.googleapis.com/auth/drive
```

マイドライブ監査クライアントは、完全監査を有効にしていても常に `drive.readonly` だけを要求します。そのため、完全監査構成でも上記2スコープをドメイン全体の委任へ登録してください。

5. 日常利用しない専用 Workspace ユーザーへ `Drive とドキュメント` 管理者権限を付与し、そのメールアドレスを `GOOGLE_IMPERSONATED_ADMIN` に設定します。
6. マイドライブ監査を許可する Workspace ドメインを `AUDITABLE_USER_DOMAINS` に設定します。セカンダリ ドメインを使う場合はカンマ区切りで明示します。
7. サービスアカウント鍵を Secret Manager 等で保管し、アプリへ読み取り専用でマウントします。

委任設定の反映には通常数分、場合によっては最大24時間かかります。

## 起動

```powershell
Copy-Item .env.example .env
npm install
npm start
```

`.env` で最低限、次を設定します。

```dotenv
APP_PASSWORD=十分に長いランダムな値
SESSION_SECRET=32文字以上のランダムな値
GOOGLE_SERVICE_ACCOUNT_KEY_FILE=C:\secure\service-account.json
GOOGLE_IMPERSONATED_ADMIN=drive-auditor@example.com
PRIMARY_DOMAIN=example.com
TRUSTED_DOMAINS=example.com
AUDITABLE_USER_DOMAINS=example.com
ALLOW_TEMPORARY_MANAGER_ACCESS=false
```

ブラウザで `http://localhost:3000` を開きます。完全監査を運用承認した場合だけ、`ALLOW_TEMPORARY_MANAGER_ACCESS=true` に変更してください。

サービスアカウント JSON は、ファイルの代わりに base64 形式の `GOOGLE_SERVICE_ACCOUNT_JSON_BASE64` でも渡せます。同時には設定しないでください。

## デモ

Google 環境へ接続せず、サンプル共有ドライブとサンプルユーザーのマイドライブで全画面を確認できます。

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start_demo.ps1
```

- URL: `http://localhost:3107`
- パスワード: `demo-audit-password`
- 共有ドライブ ID: `0AMockSharedDrive2026`（自動入力）
- マイドライブ対象ユーザー: `yamada@example.com`（自動入力）

デモモードは本番環境では起動できません。

## Docker

```powershell
docker build -t shared-drive-auditor .
docker run --rm -p 3000:3000 `
  --env-file .env `
  -v C:\secure\service-account.json:/run/secrets/google-service-account.json:ro `
  -v drive-audit-data:/app/data `
  -e GOOGLE_SERVICE_ACCOUNT_KEY_FILE=/run/secrets/google-service-account.json `
  shared-drive-auditor
```

本番では TLS と組織 SSO/IAP を備えたリバースプロキシの背後に置き、アプリポートへ直接到達できないようにしてください。

## 主な環境変数

| 変数 | 既定値 | 説明 |
|---|---:|---|
| `APP_PASSWORD` | 必須 | Web コンソールの共有パスワード。前段の SSO/IAP も併用してください。 |
| `SESSION_SECRET` | 必須 | 署名 Cookie 用。32文字以上。 |
| `GOOGLE_SERVICE_ACCOUNT_KEY_FILE` | — | サービスアカウント JSON のパス。 |
| `GOOGLE_IMPERSONATED_ADMIN` | 必須 | 委任先の専用 Workspace 管理者。 |
| `PRIMARY_DOMAIN` | 委任先メールのドメイン | 内外判定の主ドメイン。 |
| `TRUSTED_DOMAINS` | `PRIMARY_DOMAIN` | 内部扱いするドメインのカンマ区切り。 |
| `AUDITABLE_USER_DOMAINS` | `PRIMARY_DOMAIN` | マイドライブ監査を許可する Workspace ドメインのカンマ区切り。 |
| `ALLOW_TEMPORARY_MANAGER_ACCESS` | `false` | 完全監査を許可。`true` では full Drive スコープが必要。 |
| `TEMPORARY_ACCESS_DEFAULT_MINUTES` | `15` | 一時 Manager アクセスの標準保持時間。 |
| `TEMPORARY_ACCESS_MAX_MINUTES` | `60` | UI から指定できる最大保持時間。 |
| `MAX_AUDIT_FILES` | `50000` | 1監査の最大取得件数。到達時は結果を「不完全」と表示。 |
| `MAX_PREVIEW_BYTES` | `2097152` | テキスト本文プレビュー上限。 |
| `MAX_DOWNLOAD_BYTES` | `104857600` | アプリ経由ダウンロード上限。 |
| `STALE_FILE_DAYS` | `365` | 長期未更新と判定する日数。 |
| `AUDIT_RESULT_TTL_MINUTES` | `120` | メモリ上の監査結果保持時間。 |
| `AUDIT_LOG_PATH` | `./data/audit-events.ndjson` | 内容を含まない操作証跡。 |
| `LEASE_LEDGER_PATH` | `./data/access-leases.json` | 一時権限復元用の安全台帳。 |

## セキュリティと運用

- 本番は**単一インスタンス**で運用してください。監査結果はプロセスメモリ、一時権限台帳はローカル JSON のため、複数レプリカには対応していません。
- `data/` を暗号化された永続ボリュームへ置き、台帳の消失を監視してください。
- サービスアカウント、Cloud プロジェクト、委任先管理者を本アプリ専用にします。
- サービスアカウント鍵をソース管理へ入れず、定期ローテーションします。
- `APP_PASSWORD` だけをインターネット境界の認証に使わず、前段に組織 SSO/IAP とアクセス制御を設けます。
- マイドライブ監査はユーザー本人の同意画面を介さず実行できるため、`AUDITABLE_USER_DOMAINS`、SSO/IAP、運用承認で実行者と対象を厳格に制限します。
- 操作証跡はファイル名・本文を記録しません。監査 ID、対象ユーザーのメールアドレス、ドライブ ID、ファイル ID、IP の HMAC 短縮値を記録します。
- CSV は表計算ソフトの数式インジェクション対策を行っています。
- 本文を返すレスポンスは `no-store`、`nosniff`、sandbox CSP を付け、HTML/SVG は実行せずテキストとして表示します。
- `anyone` 権限や外部共有の検出は、組織の DLP、分類ラベル、法務判断を代替しません。

## 対応範囲と制限

- Google Workspace ファイルの標準 `files.export` は 10 MB 制限があります。[Google 公式資料](https://developers.google.com/workspace/drive/api/guides/manage-downloads)
- スプレッドシートの CSV 本文プレビューはエクスポート仕様に従い、単一シート相当になる場合があります。PDF ダウンロードも利用できます。
- Google Vids の長時間ダウンロード API、OCR、Office ファイルのブラウザ内レンダリング、マルウェア検査は実装していません。
- 実行形式・マクロ形式の検出は拡張子／MIME タイプに基づく注意喚起であり、ファイル内容のマルウェア判定ではありません。
- `MAX_AUDIT_FILES` または Google API の `incompleteSearch` に達した場合、完全監査とは表示しません。
- マイドライブ監査は対象ユーザーが所有する項目を対象とします。共有された項目、共有ドライブ項目、ゴミ箱内の項目は対象外です。
- 削除済み、停止中、または委任できないユーザーは監査できません。ユーザー エイリアスよりプライマリ メールアドレスの指定を推奨します。
- Drive API のクォータと組織ポリシーが適用されます。

## テスト

```powershell
npm run check
npm test
```

ローカルに Python Playwright と Chromium がある場合、実画面のスモークテストも実行できます。テスト自身が mock サーバーを起動・終了します。

```powershell
python .\scripts\browser_smoke.py
```

スクリーンショットは `artifacts/` に出力されます。

## 構成

```text
src/
  google/        Google Drive / mock プロバイダー
  security/      署名セッション、CSRF、セキュリティヘッダー
  services/      監査、リスク検出、操作証跡、一時権限台帳
  util/          入力検証、エラー変換
public/          日本語 Web UI
test/            API 統合テスト
scripts/         デモ起動・ブラウザスモークテスト
```
