import { Readable } from 'node:stream';
import { AppError } from '../util/errors.js';

const DRIVE_ID = '0AMockSharedDrive2026';
const ROOT = DRIVE_ID;
const MY_DRIVE_USER = 'yamada@example.com';
const MY_DRIVE_ROOT = 'mock-my-drive-root-yamada';
const FOLDER_MIME = 'application/vnd.google-apps.folder';

const members = [
  { id: 'perm-manager', displayName: '田中 管理者', type: 'user', role: 'organizer', emailAddress: 'tanaka@example.com' },
  { id: 'perm-group', displayName: '経営企画部', type: 'group', role: 'fileOrganizer', emailAddress: 'planning@example.com' },
  { id: 'perm-agency', displayName: 'External Design Partner', type: 'group', role: 'writer', emailAddress: 'studio@partner.example' },
  { id: 'perm-auditor', displayName: 'Drive Auditor', type: 'user', role: 'reader', emailAddress: 'drive-auditor@example.com' },
];

const basePermissions = [
  { id: 'perm-group', type: 'group', role: 'fileOrganizer', emailAddress: 'planning@example.com', permissionDetails: [{ inherited: true, inheritedFrom: ROOT, role: 'fileOrganizer', permissionType: 'member' }] },
];

const anyonePermission = { id: 'perm-anyone', type: 'anyone', role: 'reader', allowFileDiscovery: false };
const externalPermission = { id: 'perm-ext', type: 'user', role: 'writer', emailAddress: 'freelancer@outside.example' };

const files = [
  { id: 'folder-board', name: '01_取締役会', mimeType: FOLDER_MIME, parents: [ROOT], createdTime: '2022-04-02T01:10:00Z', modifiedTime: '2026-07-08T04:20:00Z', permissions: basePermissions },
  { id: 'folder-finance', name: '02_財務・予算', mimeType: FOLDER_MIME, parents: [ROOT], createdTime: '2022-04-02T01:12:00Z', modifiedTime: '2026-07-10T08:10:00Z', permissions: basePermissions },
  { id: 'folder-project', name: '03_Project Aurora', mimeType: FOLDER_MIME, parents: [ROOT], createdTime: '2025-10-11T02:00:00Z', modifiedTime: '2026-07-12T11:44:00Z', permissions: [...basePermissions, externalPermission] },
  { id: 'folder-archive', name: '99_Archive', mimeType: FOLDER_MIME, parents: [ROOT], createdTime: '2021-01-05T02:00:00Z', modifiedTime: '2023-02-12T11:44:00Z', permissions: basePermissions },
  { id: 'doc-board-minutes', name: '2026年7月 取締役会議事録', mimeType: 'application/vnd.google-apps.document', parents: ['folder-board'], createdTime: '2026-07-08T04:20:00Z', modifiedTime: '2026-07-08T06:42:00Z', permissions: basePermissions, lastModifyingUser: { displayName: '田中 管理者', emailAddress: 'tanaka@example.com' }, capabilities: { canDownload: true }, version: '18' },
  { id: 'sheet-budget', name: 'FY2026 予算実績管理', mimeType: 'application/vnd.google-apps.spreadsheet', parents: ['folder-finance'], createdTime: '2026-01-06T01:10:00Z', modifiedTime: '2026-07-12T09:12:00Z', permissions: basePermissions, lastModifyingUser: { displayName: '佐藤 経理', emailAddress: 'sato@example.com' }, capabilities: { canDownload: true }, version: '294' },
  { id: 'pdf-report', name: '月次経営レポート_2026-06.pdf', mimeType: 'application/pdf', parents: ['folder-finance'], size: '2849012', createdTime: '2026-07-02T03:20:00Z', modifiedTime: '2026-07-02T03:20:00Z', permissions: basePermissions, md5Checksum: '48c0ffee48c0ffee', capabilities: { canDownload: true } },
  { id: 'doc-plan', name: 'Aurora 市場投入計画', mimeType: 'application/vnd.google-apps.document', parents: ['folder-project'], createdTime: '2026-02-08T04:20:00Z', modifiedTime: '2026-07-11T10:30:00Z', permissions: [...basePermissions, externalPermission], capabilities: { canDownload: true } },
  { id: 'slides-launch', name: 'ローンチ発表資料 v12', mimeType: 'application/vnd.google-apps.presentation', parents: ['folder-project'], createdTime: '2026-04-14T07:00:00Z', modifiedTime: '2026-07-12T11:44:00Z', permissions: [...basePermissions, externalPermission], capabilities: { canDownload: true } },
  { id: 'image-logo', name: 'aurora-hero.png', mimeType: 'image/png', parents: ['folder-project'], size: '1849201', createdTime: '2026-05-01T01:00:00Z', modifiedTime: '2026-05-01T01:00:00Z', permissions: basePermissions, capabilities: { canDownload: true } },
  { id: 'text-notes', name: '移行メモ.txt', mimeType: 'text/plain', parents: ['folder-project'], size: '1324', createdTime: '2026-06-20T01:00:00Z', modifiedTime: '2026-07-10T01:00:00Z', permissions: basePermissions, capabilities: { canDownload: true } },
  { id: 'public-price', name: '旧価格表_社外共有', mimeType: 'application/vnd.google-apps.spreadsheet', parents: ['folder-archive'], createdTime: '2022-03-05T01:00:00Z', modifiedTime: '2022-03-18T01:00:00Z', permissions: [...basePermissions, anyonePermission], capabilities: { canDownload: true } },
  { id: 'external-contract', name: '業務委託契約書_ドラフト.docx', mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', parents: ['folder-project'], size: '524331', createdTime: '2026-06-28T01:00:00Z', modifiedTime: '2026-07-09T03:00:00Z', permissions: [...basePermissions, externalPermission], capabilities: { canDownload: true } },
  { id: 'archive-source', name: 'legacy_source_backup.zip', mimeType: 'application/zip', parents: ['folder-archive'], size: '894322112', createdTime: '2021-06-28T01:00:00Z', modifiedTime: '2021-06-28T03:00:00Z', permissions: basePermissions, capabilities: { canDownload: true } },
  { id: 'macro-sheet', name: '集計ツール.xlsm', mimeType: 'application/vnd.ms-excel.sheet.macroenabled.12', parents: ['folder-finance'], size: '4231192', createdTime: '2024-02-18T01:00:00Z', modifiedTime: '2025-01-08T03:00:00Z', permissions: basePermissions, capabilities: { canDownload: true } },
  { id: 'shortcut-spec', name: '製品仕様へのショートカット', mimeType: 'application/vnd.google-apps.shortcut', parents: ['folder-project'], createdTime: '2026-07-01T01:00:00Z', modifiedTime: '2026-07-01T01:00:00Z', permissions: basePermissions, shortcutDetails: { targetId: 'doc-plan', targetMimeType: 'application/vnd.google-apps.document' } },
];

const myDriveOwner = { id: 'my-owner', displayName: '山田 花子', type: 'user', role: 'owner', emailAddress: MY_DRIVE_USER };
const myDriveExternal = { id: 'my-external', displayName: 'Outside Reviewer', type: 'user', role: 'commenter', emailAddress: 'reviewer@outside.example' };
const myDriveInternal = { id: 'my-internal', displayName: '営業チーム', type: 'group', role: 'reader', emailAddress: 'sales@example.com' };
const myDriveAnyone = { id: 'my-anyone', type: 'anyone', role: 'reader', allowFileDiscovery: false };

const myDriveFiles = [
  { id: 'my-folder-proposals', name: '提案書', mimeType: FOLDER_MIME, parents: [MY_DRIVE_ROOT], ownedByMe: true, owners: [myDriveOwner], createdTime: '2025-04-01T01:00:00Z', modifiedTime: '2026-07-12T04:30:00Z', permissions: [myDriveOwner, myDriveInternal], capabilities: { canDownload: true } },
  { id: 'my-doc-roadmap', name: '新サービス計画書', mimeType: 'application/vnd.google-apps.document', parents: ['my-folder-proposals'], ownedByMe: true, owners: [myDriveOwner], createdTime: '2026-05-01T01:00:00Z', modifiedTime: '2026-07-12T04:30:00Z', permissions: [myDriveOwner, myDriveInternal, myDriveExternal], capabilities: { canDownload: true }, lastModifyingUser: { displayName: '山田 花子', emailAddress: MY_DRIVE_USER } },
  { id: 'my-sheet-event', name: '公開イベント申込状況', mimeType: 'application/vnd.google-apps.spreadsheet', parents: [MY_DRIVE_ROOT], ownedByMe: true, owners: [myDriveOwner], createdTime: '2024-02-01T01:00:00Z', modifiedTime: '2026-07-10T07:00:00Z', permissions: [myDriveOwner, myDriveAnyone], capabilities: { canDownload: true } },
  { id: 'my-text-handover', name: '引継ぎメモ.txt', mimeType: 'text/plain', parents: [MY_DRIVE_ROOT], ownedByMe: true, owners: [myDriveOwner], size: '968', createdTime: '2023-01-10T01:00:00Z', modifiedTime: '2023-06-01T01:00:00Z', permissions: [myDriveOwner], capabilities: { canDownload: true } },
  { id: 'my-shared-with-me', name: '他ユーザーから共有された資料', mimeType: 'application/vnd.google-apps.document', parents: ['someone-elses-folder'], ownedByMe: false, owners: [{ id: 'other-owner', type: 'user', role: 'owner', emailAddress: 'sato@example.com' }], modifiedTime: '2026-07-11T01:00:00Z', permissions: [{ id: 'other-owner', type: 'user', role: 'owner', emailAddress: 'sato@example.com' }, { id: 'my-reader', type: 'user', role: 'reader', emailAddress: MY_DRIVE_USER }], capabilities: { canDownload: true } },
];

const contents = new Map([
  ['doc-board-minutes', '2026年7月 取締役会議事録\n\n日時: 2026年7月8日 13:00–14:30\n出席: 田中、佐藤、鈴木\n\n決議事項\n1. Project Aurora の正式ローンチ日を9月15日とする。\n2. 第3四半期の追加予算を承認する。\n\n要対応\n・広報チームは7月末までに発表計画を確定する。\n・財務チームは更新後の予算表を共有する。'],
  ['sheet-budget', '部門,年間予算,6月実績,進捗率\n営業,120000000,58400000,48.7%\n開発,210000000,112300000,53.5%\n管理,68000000,31000000,45.6%'],
  ['doc-plan', 'Project Aurora 市場投入計画\n\n目的\n次世代サービスを国内の中堅企業向けに展開する。\n\nマイルストーン\n・7月: ベータ完了\n・8月: パートナー研修\n・9月15日: 一般提供開始\n\n機密区分: 社外秘'],
  ['slides-launch', 'Project Aurora\n働き方を、もっと明快に。\n\n01 課題\n02 ソリューション\n03 導入効果\n04 ロードマップ'],
  ['text-notes', '移行手順メモ\n- 金曜日 20:00 に旧システムを読み取り専用化\n- バックアップのハッシュを照合\n- 月曜日 08:00 に新環境を公開\n'],
  ['public-price', 'プラン,月額\nBasic,9800\nBusiness,29800\nEnterprise,要問い合わせ'],
  ['pdf-report', 'デモ環境では PDF バイナリの代わりに、この説明テキストを返します。'],
  ['external-contract', 'Mock DOCX content'],
  ['my-doc-roadmap', '新サービス計画書\n\n目的\n顧客向けポータルを刷新し、問い合わせ対応を効率化する。\n\n公開予定: 2026年10月\n機密区分: 社外秘'],
  ['my-sheet-event', '申込者,会社,状態\n佐々木,Example株式会社,確認済み\n高橋,Sample合同会社,未確認'],
  ['my-text-handover', '引継ぎ事項\n- 月次レポートの更新\n- 共有先の棚卸し\n'],
]);

export class MockDriveProvider {
  constructor(config) {
    this.config = config;
    this.memberState = members.map((member) => ({ ...member }));
    this.lastContentSubject = null;
  }

  async init() {}

  assertDrive(driveId) {
    if (driveId !== DRIVE_ID) throw new AppError(404, 'DRIVE_ITEM_NOT_FOUND', 'デモ用共有ドライブが見つかりません。');
  }

  assertUser(userEmail) {
    if (String(userEmail).toLowerCase() !== MY_DRIVE_USER) {
      throw new AppError(404, 'DRIVE_ITEM_NOT_FOUND', 'デモ用ユーザーのマイドライブが見つかりません。');
    }
  }

  async getDrive(driveId) {
    this.assertDrive(driveId);
    return {
      id: DRIVE_ID,
      name: '経営企画・Project Aurora',
      colorRgb: '#3267e3',
      createdTime: '2021-04-01T00:00:00Z',
      hidden: false,
      restrictions: {
        copyRequiresWriterPermission: false,
        domainUsersOnly: false,
        driveMembersOnly: false,
        adminManagedRestrictions: true,
        sharingFoldersRequiresOrganizerPermission: true,
      },
      capabilities: { canDownload: true, canListChildren: true, canManageMembers: true },
    };
  }

  async listMembers(driveId) {
    this.assertDrive(driveId);
    return this.memberState.map((item) => ({ ...item }));
  }

  async ensureManagerAccess(driveId) {
    this.assertDrive(driveId);
    const permission = this.memberState.find((item) => item.emailAddress === this.config.impersonatedAdmin);
    if (permission?.role === 'organizer') return { changed: false, reason: 'already_manager', permissionId: permission.id };
    if (permission) {
      const previousRole = permission.role;
      permission.role = 'organizer';
      return { changed: true, action: 'upgraded', permissionId: permission.id, previousRole, permission: { ...permission } };
    }
    const created = { id: 'perm-temp-auditor', displayName: 'Drive Auditor', type: 'user', role: 'organizer', emailAddress: this.config.impersonatedAdmin };
    this.memberState.push(created);
    return { changed: true, action: 'created', permissionId: created.id, previousRole: null, permission: created };
  }

  async restoreAccess(lease) {
    const index = this.memberState.findIndex((item) => item.id === lease.permissionId);
    if (lease.action === 'created') {
      if (index >= 0) this.memberState.splice(index, 1);
      return { restored: true, reason: 'removed' };
    }
    if (index >= 0) this.memberState[index].role = lease.previousRole;
    return { restored: true, reason: 'role_restored' };
  }

  async listFiles(driveId, { maxFiles, onProgress } = {}) {
    this.assertDrive(driveId);
    const selected = files.slice(0, maxFiles).map((item) => ({ ...item }));
    onProgress?.(selected.length);
    await new Promise((resolve) => setTimeout(resolve, 220));
    return { files: selected, incompleteSearch: false, truncated: files.length > maxFiles };
  }

  async getMyDrive(userEmail) {
    this.assertUser(userEmail);
    return {
      id: MY_DRIVE_ROOT,
      name: `${MY_DRIVE_USER} のマイドライブ`,
      rootName: 'マイドライブ',
      userEmail: MY_DRIVE_USER,
      sourceType: 'myDrive',
      capabilities: { canDownload: true, canListChildren: true, canShare: true },
    };
  }

  async listMyDrive(userEmail, { maxFiles, onProgress } = {}) {
    this.assertUser(userEmail);
    const ownedFiles = myDriveFiles.filter((item) => item.ownedByMe !== false);
    const selected = ownedFiles.slice(0, maxFiles).map((item) => ({ ...item }));
    onProgress?.(selected.length);
    await new Promise((resolve) => setTimeout(resolve, 180));
    return { files: selected, incompleteSearch: false, truncated: ownedFiles.length > maxFiles };
  }

  async getFile(fileId) {
    const file = [...files, ...myDriveFiles].find((item) => item.id === fileId);
    if (!file) throw new AppError(404, 'DRIVE_ITEM_NOT_FOUND', 'デモ用ファイルが見つかりません。');
    return { ...file };
  }

  async getContentStream(file, representation, { subjectEmail } = {}) {
    this.lastContentSubject = subjectEmail || null;
    const content = contents.get(file.id) || `デモファイル: ${file.name}`;
    const buffer = file.id === 'image-logo'
      ? Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64')
      : Buffer.from(content, 'utf8');
    return {
      stream: Readable.from(buffer),
      contentType: representation.contentType || (file.mimeType === 'application/pdf' ? 'text/plain; charset=utf-8' : file.mimeType),
      contentLength: buffer.length,
    };
  }
}
