package w32

import (
	"syscall"
	"unsafe"
)

var (
	modmssign32 = syscall.NewLazyDLL("Mssign32.dll")

	procSignerSignEx            = modmssign32.NewProc("SignerSignEx")
	procSignerFreeSignerContext = modmssign32.NewProc("SignerFreeSignerContext")
)

type SIGNER_FILE_INFO struct {
	CbSize       DWORD
	PwszFileName uintptr
	HFile        HANDLE
}

type SIGNER_BLOB_INFO struct {
	CbSize          DWORD
	PGuidSubject    *GUID
	CbBlob          DWORD
	PbBlob          uintptr
	PwszDisplayName uintptr
}

type SIGNER_SUBJECT_INFO struct {
	CbSize          DWORD
	PdwIndex        *DWORD
	DwSubjectChoice DWORD
	Union           uintptr
}

type SIGNER_CERT_STORE_INFO struct {
	CbSize       DWORD
	PSigningCert *CERT_CONTEXT
	DwCertPolicy DWORD
	HCertStore   HANDLE
}

type SIGNER_SPC_CHAIN_INFO struct {
	CbSize       DWORD
	PwszSpcFile  uintptr
	DwCertPolicy DWORD
	HCertStore   HANDLE
}

type SIGNER_SIGNATURE_INFO struct {
	CbSize            DWORD
	AlgidHash         ALG_ID
	DwAttrChoice      DWORD
	Union             uintptr
	PsAuthenticated   *CRYPT_ATTRIBUTES_ARRAY
	PsUnauthenticated *CRYPT_ATTRIBUTES_ARRAY
}

type SIGNER_CERT struct {
	CbSize       DWORD
	DwCertChoice DWORD
	Union        uintptr
	Hwnd         HWND
}

type CRYPT_ATTRIBUTE struct {
	PszObjId uintptr
	CValue   DWORD
	RgValue  *CRYPT_ATTR_BLOB
}

type CRYPT_ATTRIBUTES_ARRAY struct {
	CAttr  DWORD
	RgAttr *CRYPT_ATTRIBUTE
}

type SIGNER_PROVIDER_INFO struct {
	cbSize           DWORD
	pwszProviderName uintptr
	dwProviderType   DWORD
	dwKeySpec        DWORD
	dwPvkChoice      DWORD
	Union            uintptr
}

type SIGNER_CONTEXT struct {
	CbSize DWORD
	CbBlob DWORD
	PbBlob uintptr
}

const (
	SIGNER_SUBJECT_FILE = 1
	SIGNER_SUBJECT_BLOB = 2
	// SIGNER_CERT
	SIGNER_CERT_SPC_FILE  = 1
	SIGNER_CERT_STORE     = 2
	SIGNER_CERT_SPC_CHAIN = 3
	// SIGNER_SPC_CHAIN_INFO
	SIGNER_CERT_POLICY_STORE         = 1
	SIGNER_CERT_POLICY_CHAIN         = 2
	SIGNER_CERT_POLICY_CHAIN_NO_ROOT = 8
	// SIGNER_SIGNATURE_INFO
	SIGNER_NO_ATTR       = 0
	SIGNER_AUTHCODE_ATTR = 1
	// SIGNER_PROVIDER_INFO
)
const (
	ALG_CLASS_ANY          = (0)
	ALG_CLASS_SIGNATURE    = (1 << 13)
	ALG_CLASS_MSG_ENCRYPT  = (2 << 13)
	ALG_CLASS_DATA_ENCRYPT = (3 << 13)
	ALG_CLASS_HASH         = (4 << 13)
	ALG_CLASS_KEY_EXCHANGE = (5 << 13)
	ALG_CLASS_ALL          = (7 << 13)

	ALG_TYPE_ANY           = (0)
	ALG_TYPE_DSS           = (1 << 9)
	ALG_TYPE_RSA           = (2 << 9)
	ALG_TYPE_BLOCK         = (3 << 9)
	ALG_TYPE_STREAM        = (4 << 9)
	ALG_TYPE_DH            = (5 << 9)
	ALG_TYPE_SECURECHANNEL = (6 << 9)

	ALG_SID_MD2        = 1
	ALG_SID_MD4        = 2
	ALG_SID_MD5        = 3
	ALG_SID_SHA        = 4
	ALG_SID_SHA1       = 4
	ALG_SID_MAC        = 5
	ALG_SID_RIPEMD     = 6
	ALG_SID_RIPEMD160  = 7
	ALG_SID_SSL3SHAMD5 = 8
	ALG_SID_HMAC       = 9
	ALG_SID_TLS1PRF    = 10
	ALG_SID_SHA_256    = 12

	CALG_SHA1    = ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA1
	CALG_SHA_256 = ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA_256
)

const (
	SPC_TIME_STAMP_REQUEST_OBJID        = "1.3.6.1.4.1.311.3.2.1"
	SPC_INDIRECT_DATA_OBJID             = "1.3.6.1.4.1.311.2.1.4"
	SPC_SP_AGENCY_INFO_OBJID            = "1.3.6.1.4.1.311.2.1.10"
	SPC_STATEMENT_TYPE_OBJID            = "1.3.6.1.4.1.311.2.1.11"
	SPC_SP_OPUS_INFO_OBJID              = "1.3.6.1.4.1.311.2.1.12"
	SPC_CERT_EXTENSIONS_OBJID           = "1.3.6.1.4.1.311.2.1.14"
	SPC_PE_IMAGE_DATA_OBJID             = "1.3.6.1.4.1.311.2.1.15"
	SPC_RAW_FILE_DATA_OBJID             = "1.3.6.1.4.1.311.2.1.18"
	SPC_STRUCTURED_STORAGE_DATA_OBJID   = "1.3.6.1.4.1.311.2.1.19"
	SPC_JAVA_CLASS_DATA_OBJID           = "1.3.6.1.4.1.311.2.1.20"
	SPC_INDIVIDUAL_SP_KEY_PURPOSE_OBJID = "1.3.6.1.4.1.311.2.1.21"
	SPC_COMMERCIAL_SP_KEY_PURPOSE_OBJID = "1.3.6.1.4.1.311.2.1.22"
	SPC_CAB_DATA_OBJID                  = "1.3.6.1.4.1.311.2.1.25"
	SPC_GLUE_RDN_OBJID                  = "1.3.6.1.4.1.311.2.1.25"
	SPC_MINIMAL_CRITERIA_OBJID          = "1.3.6.1.4.1.311.2.1.26"
	SPC_FINANCIAL_CRITERIA_OBJID        = "1.3.6.1.4.1.311.2.1.27"
	SPC_LINK_OBJID                      = "1.3.6.1.4.1.311.2.1.28"
	SPC_SIGINFO_OBJID                   = "1.3.6.1.4.1.311.2.1.30"
)

var (
	SP_OPUS_INFO_DATA   = []byte{0x30, 0x00}
	STATEMENT_TYPE_DATA = []byte{0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x15}
)

func SignerSignEx(
	dwFlags DWORD,
	pSubjectInfo *SIGNER_SUBJECT_INFO,
	pSignerCert *SIGNER_CERT,
	pSignatureInfo *SIGNER_SIGNATURE_INFO,
	pProviderInfo *SIGNER_PROVIDER_INFO,
	pwszHttpTimeStamp uintptr,
	psRequest *CRYPT_ATTRIBUTES_ARRAY,
	pSipData uintptr,
	ppSignerContext **SIGNER_CONTEXT,
) bool {
	ret, _, _ := procSignerSignEx.Call(
		uintptr(dwFlags),
		uintptr(unsafe.Pointer(pSubjectInfo)),
		uintptr(unsafe.Pointer(pSignerCert)),
		uintptr(unsafe.Pointer(pSignatureInfo)),
		uintptr(unsafe.Pointer(pProviderInfo)),
		pwszHttpTimeStamp,
		uintptr(unsafe.Pointer(psRequest)),
		pSipData,
		uintptr(unsafe.Pointer(ppSignerContext)),
	)
	return ret == 0
}

func SignerFreeSignerContext(
	pSignerContext *SIGNER_CONTEXT,
) bool {
	ret, _, _ := procSignerFreeSignerContext.Call(uintptr(unsafe.Pointer(pSignerContext)))
	return ret == 0
}
