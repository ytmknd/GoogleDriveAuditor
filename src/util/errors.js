export class AppError extends Error {
  constructor(status, code, message, details = undefined) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function googleErrorToAppError(error, fallbackMessage = 'Google Drive API の処理に失敗しました。') {
  if (error instanceof AppError) return error;

  const status = Number(error?.response?.status || error?.code || 500);
  const reason = error?.response?.data?.error?.errors?.[0]?.reason;
  const oauthError = error?.response?.data?.error || error?.code;

  if (status === 401 || ['unauthorized_client', 'invalid_grant'].includes(oauthError)) {
    return new AppError(502, 'GOOGLE_AUTH_FAILED', 'Google の認証に失敗しました。サービスアカウント、ドメイン全体の委任、対象ユーザーの状態を確認してください。');
  }
  if (status === 403) {
    const code = reason === 'download_restricted_for_revision'
      ? 'DOWNLOAD_RESTRICTED'
      : 'GOOGLE_ACCESS_DENIED';
    return new AppError(403, code, 'Google Drive へのアクセスが拒否されました。管理者権限、OAuth スコープ、委任対象ユーザーまたは共有ドライブの権限を確認してください。');
  }
  if (status === 404) {
    return new AppError(404, 'DRIVE_ITEM_NOT_FOUND', '指定された監査対象またはファイルが見つかりません。');
  }
  if (status === 429) {
    return new AppError(429, 'GOOGLE_RATE_LIMITED', 'Google Drive API の割り当て上限に達しました。しばらく待って再試行してください。');
  }
  if (status >= 500 && status < 600) {
    return new AppError(502, 'GOOGLE_SERVICE_ERROR', 'Google Drive API が一時的に利用できません。時間を置いて再試行してください。');
  }
  return new AppError(500, 'GOOGLE_API_ERROR', fallbackMessage);
}

export function publicError(error, requestId) {
  const appError = error instanceof AppError
    ? error
    : new AppError(500, 'INTERNAL_ERROR', '予期しないエラーが発生しました。');

  return {
    error: {
      code: appError.code,
      message: appError.message,
      ...(appError.details ? { details: appError.details } : {}),
      requestId,
    },
  };
}
