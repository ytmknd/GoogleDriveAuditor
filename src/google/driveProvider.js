import fs from 'node:fs/promises';
import { google } from 'googleapis';
import { AppError, googleErrorToAppError } from '../util/errors.js';

const READONLY_SCOPE = 'https://www.googleapis.com/auth/drive.readonly';
const FULL_SCOPE = 'https://www.googleapis.com/auth/drive';

const DRIVE_FIELDS = [
  'id', 'name', 'colorRgb', 'createdTime', 'hidden',
  'capabilities(canAddChildren,canComment,canCopy,canDeleteDrive,canDownload,canEdit,canListChildren,canManageMembers,canReadRevisions,canRenameDrive,canShare,canChangeDownloadRestriction)',
  'restrictions(copyRequiresWriterPermission,domainUsersOnly,driveMembersOnly,adminManagedRestrictions,sharingFoldersRequiresOrganizerPermission,downloadRestriction)',
].join(',');

const PERMISSION_FIELDS = [
  'id', 'displayName', 'type', 'role', 'emailAddress', 'domain',
  'allowFileDiscovery', 'deleted', 'expirationTime', 'view',
  'permissionDetails(permissionType,inheritedFrom,role,inherited)',
].join(',');

const FILE_FIELDS = [
  'id', 'name', 'mimeType', 'parents', 'driveId', 'createdTime', 'modifiedTime',
  'size', 'quotaBytesUsed', 'md5Checksum', 'sha256Checksum', 'fileExtension',
  'fullFileExtension', 'originalFilename', 'description', 'webViewLink', 'trashed',
  'ownedByMe', 'owners(displayName,emailAddress,me,permissionId)',
  'copyRequiresWriterPermission', 'version',
  'capabilities(canDownload,canReadDrive,canReadRevisions,canShare)',
  'contentRestrictions(readOnly,reason,restrictionTime,type)',
  `permissions(${PERMISSION_FIELDS})`,
  'shortcutDetails(targetId,targetMimeType)',
  'lastModifyingUser(displayName,emailAddress)',
].join(',');

function parseServiceAccount(config) {
  if (config.keyJsonBase64) {
    try {
      return JSON.parse(Buffer.from(config.keyJsonBase64, 'base64').toString('utf8'));
    } catch {
      throw new Error('GOOGLE_SERVICE_ACCOUNT_JSON_BASE64 is not valid base64-encoded JSON.');
    }
  }
  if (!config.keyFile) {
    throw new Error('GOOGLE_SERVICE_ACCOUNT_KEY_FILE or GOOGLE_SERVICE_ACCOUNT_JSON_BASE64 is required.');
  }
  return fs.readFile(config.keyFile, 'utf8').then((value) => JSON.parse(value));
}

export class GoogleDriveProvider {
  constructor(config) {
    this.config = config;
    this.drive = null;
    this.credentials = null;
    this.userDrives = new Map();
  }

  async init() {
    const credentials = await parseServiceAccount(this.config);
    if (!credentials.client_email || !credentials.private_key) {
      throw new Error('The service-account JSON is missing client_email or private_key.');
    }
    this.credentials = credentials;

    const auth = new google.auth.JWT({
      email: credentials.client_email,
      key: credentials.private_key,
      scopes: [this.config.allowTemporaryManagerAccess ? FULL_SCOPE : READONLY_SCOPE],
      subject: this.config.impersonatedAdmin,
    });
    this.drive = google.drive({ version: 'v3', auth });
    await auth.authorize();
  }

  assertReady() {
    if (!this.drive || !this.credentials) throw new AppError(503, 'PROVIDER_NOT_READY', 'Google Drive 接続が初期化されていません。');
  }

  async driveForUser(userEmail) {
    this.assertReady();
    const subject = String(userEmail).trim().toLowerCase();
    if (this.userDrives.has(subject)) return this.userDrives.get(subject);

    const auth = new google.auth.JWT({
      email: this.credentials.client_email,
      key: this.credentials.private_key,
      // User My Drive audits never modify Drive state, even when the admin
      // client is configured with the full scope for temporary Manager access.
      scopes: [READONLY_SCOPE],
      subject,
    });
    await auth.authorize();
    const drive = google.drive({ version: 'v3', auth });
    this.userDrives.set(subject, drive);
    return drive;
  }

  async getDrive(driveId) {
    this.assertReady();
    try {
      const response = await this.drive.drives.get({
        driveId,
        useDomainAdminAccess: true,
        fields: DRIVE_FIELDS,
      });
      return response.data;
    } catch (error) {
      throw googleErrorToAppError(error, '共有ドライブ情報を取得できませんでした。');
    }
  }

  async listMembers(driveId) {
    this.assertReady();
    const permissions = [];
    let pageToken;
    try {
      do {
        const response = await this.drive.permissions.list({
          fileId: driveId,
          pageSize: 100,
          pageToken,
          supportsAllDrives: true,
          useDomainAdminAccess: true,
          fields: `nextPageToken,permissions(${PERMISSION_FIELDS})`,
        });
        permissions.push(...(response.data.permissions || []));
        pageToken = response.data.nextPageToken || undefined;
      } while (pageToken);
      return permissions;
    } catch (error) {
      throw googleErrorToAppError(error, '共有ドライブのメンバーを取得できませんでした。');
    }
  }

  async ensureManagerAccess(driveId, members) {
    this.assertReady();
    if (!this.config.allowTemporaryManagerAccess) {
      throw new AppError(403, 'TEMPORARY_ACCESS_DISABLED', '一時 Manager アクセスはサーバー設定で無効です。');
    }

    const adminEmail = this.config.impersonatedAdmin.toLowerCase();
    const direct = members.find((permission) =>
      permission.type === 'user' && permission.emailAddress?.toLowerCase() === adminEmail);

    if (direct?.role === 'organizer') {
      return { changed: false, reason: 'already_manager', permissionId: direct.id };
    }

    try {
      if (direct) {
        const response = await this.drive.permissions.update({
          fileId: driveId,
          permissionId: direct.id,
          supportsAllDrives: true,
          useDomainAdminAccess: true,
          requestBody: { role: 'organizer' },
          fields: PERMISSION_FIELDS,
        });
        return {
          changed: true,
          action: 'upgraded',
          permissionId: direct.id,
          previousRole: direct.role,
          permission: response.data,
        };
      }

      const response = await this.drive.permissions.create({
        fileId: driveId,
        supportsAllDrives: true,
        useDomainAdminAccess: true,
        sendNotificationEmail: false,
        requestBody: {
          type: 'user',
          role: 'organizer',
          emailAddress: this.config.impersonatedAdmin,
        },
        fields: PERMISSION_FIELDS,
      });
      return {
        changed: true,
        action: 'created',
        permissionId: response.data.id,
        previousRole: null,
        permission: response.data,
      };
    } catch (error) {
      throw googleErrorToAppError(error, '一時 Manager アクセスを付与できませんでした。');
    }
  }

  async restoreAccess(lease) {
    this.assertReady();
    try {
      let current;
      try {
        current = (await this.drive.permissions.get({
          fileId: lease.driveId,
          permissionId: lease.permissionId,
          supportsAllDrives: true,
          useDomainAdminAccess: true,
          fields: PERMISSION_FIELDS,
        })).data;
      } catch (error) {
        if (Number(error?.response?.status || error?.code) === 404 && lease.action === 'created') {
          return { restored: true, reason: 'already_removed' };
        }
        throw error;
      }

      if (current.emailAddress?.toLowerCase() !== lease.adminEmail.toLowerCase()) {
        throw new AppError(409, 'LEASE_PERMISSION_CHANGED', '一時権限が別の対象へ変更されたため、自動解除を中止しました。管理コンソールで確認してください。');
      }

      if (lease.action === 'created') {
        if (current.role !== 'organizer') {
          throw new AppError(409, 'LEASE_PERMISSION_CHANGED', '一時権限の役割が外部で変更されたため、自動削除を中止しました。管理コンソールで確認してください。');
        }
        await this.drive.permissions.delete({
          fileId: lease.driveId,
          permissionId: lease.permissionId,
          supportsAllDrives: true,
          useDomainAdminAccess: true,
        });
        return { restored: true, reason: 'removed' };
      }

      if (current.role === lease.previousRole) return { restored: true, reason: 'already_restored' };
      if (current.role !== 'organizer') {
        throw new AppError(409, 'LEASE_PERMISSION_CHANGED', '一時権限の役割が外部で変更されたため、以前の役割への復元を中止しました。');
      }
      await this.drive.permissions.update({
        fileId: lease.driveId,
        permissionId: lease.permissionId,
        supportsAllDrives: true,
        useDomainAdminAccess: true,
        requestBody: { role: lease.previousRole },
        fields: 'id,role',
      });
      return { restored: true, reason: 'role_restored' };
    } catch (error) {
      throw googleErrorToAppError(error, '一時 Manager アクセスを解除できませんでした。');
    }
  }

  async listFiles(driveId, { maxFiles, onProgress } = {}) {
    this.assertReady();
    const files = [];
    let pageToken;
    let incompleteSearch = false;
    let truncated = false;

    try {
      do {
        const remaining = Math.max(1, maxFiles - files.length);
        const response = await this.drive.files.list({
          corpora: 'drive',
          driveId,
          includeItemsFromAllDrives: true,
          supportsAllDrives: true,
          q: 'trashed = false',
          pageSize: Math.min(1000, remaining),
          pageToken,
          fields: `nextPageToken,incompleteSearch,files(${FILE_FIELDS})`,
        });
        files.push(...(response.data.files || []));
        incompleteSearch ||= Boolean(response.data.incompleteSearch);
        pageToken = response.data.nextPageToken || undefined;
        onProgress?.(files.length);
        if (files.length >= maxFiles && pageToken) {
          truncated = true;
          break;
        }
      } while (pageToken);

      return { files: files.slice(0, maxFiles), incompleteSearch, truncated };
    } catch (error) {
      throw googleErrorToAppError(error, '共有ドライブ内のファイル一覧を取得できませんでした。');
    }
  }

  async getMyDrive(userEmail) {
    try {
      const drive = await this.driveForUser(userEmail);
      const response = await drive.files.get({
        fileId: 'root',
        fields: 'id,name,mimeType,createdTime,modifiedTime,capabilities(canDownload,canListChildren,canShare)',
      });
      return {
        ...response.data,
        name: `${userEmail} のマイドライブ`,
        rootName: response.data.name,
        userEmail,
        sourceType: 'myDrive',
      };
    } catch (error) {
      throw googleErrorToAppError(error, '対象ユーザーのマイドライブ情報を取得できませんでした。');
    }
  }

  async listMyDrive(userEmail, { maxFiles, onProgress } = {}) {
    const files = [];
    let pageToken;
    let incompleteSearch = false;
    let truncated = false;
    const escapedOwner = String(userEmail).replaceAll('\\', '\\\\').replaceAll("'", "\\'");

    try {
      const drive = await this.driveForUser(userEmail);
      do {
        const remaining = Math.max(1, maxFiles - files.length);
        const response = await drive.files.list({
          corpora: 'user',
          spaces: 'drive',
          includeItemsFromAllDrives: false,
          supportsAllDrives: true,
          q: `'${escapedOwner}' in owners and trashed = false`,
          pageSize: Math.min(1000, remaining),
          pageToken,
          fields: `nextPageToken,incompleteSearch,files(${FILE_FIELDS})`,
        });
        files.push(...(response.data.files || []));
        incompleteSearch ||= Boolean(response.data.incompleteSearch);
        pageToken = response.data.nextPageToken || undefined;
        onProgress?.(files.length);
        if (files.length >= maxFiles && pageToken) {
          truncated = true;
          break;
        }
      } while (pageToken);
      return { files: files.slice(0, maxFiles), incompleteSearch, truncated };
    } catch (error) {
      throw googleErrorToAppError(error, '対象ユーザーが所有するファイル一覧を取得できませんでした。');
    }
  }

  async getFile(fileId, { subjectEmail } = {}) {
    this.assertReady();
    try {
      const drive = subjectEmail ? await this.driveForUser(subjectEmail) : this.drive;
      const response = await drive.files.get({
        fileId,
        supportsAllDrives: true,
        fields: FILE_FIELDS,
      });
      return response.data;
    } catch (error) {
      throw googleErrorToAppError(error, 'ファイル情報を取得できませんでした。');
    }
  }

  async getContentStream(file, representation, { subjectEmail } = {}) {
    this.assertReady();
    try {
      const drive = subjectEmail ? await this.driveForUser(subjectEmail) : this.drive;
      const response = representation.exportMimeType
        ? await drive.files.export({
            fileId: file.id,
            mimeType: representation.exportMimeType,
          }, { responseType: 'stream' })
        : await drive.files.get({
            fileId: file.id,
            alt: 'media',
            supportsAllDrives: true,
          }, { responseType: 'stream' });

      return {
        stream: response.data,
        contentType: response.headers?.['content-type'] || representation.contentType || file.mimeType,
        contentLength: Number(response.headers?.['content-length']) || null,
      };
    } catch (error) {
      throw googleErrorToAppError(error, 'ファイル内容を取得できませんでした。');
    }
  }
}
