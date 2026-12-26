package zoo

import zoo.cases.Kt001AesGcmConst
import zoo.cases.Kt002AesCbcConst
import zoo.cases.Kt003AesBare
import zoo.cases.Kt004ChaChaPoly
import zoo.cases.Kt005AesConcat
import zoo.cases.Kt006AesStringBuilder
import zoo.cases.Kt007AesStringConcat
import zoo.cases.Kt008ConstValOther
import zoo.cases.Kt009ObjectVal
import zoo.cases.Kt010CompanionVal
import zoo.cases.Kt011StaticWrittenTwice
import zoo.cases.Kt012RsaKpg1024
import zoo.cases.Kt013EcKpgP256
import zoo.cases.Kt014HmacKeyGen
import zoo.cases.Kt015SigEcdsa
import zoo.cases.Kt016SigSha1Rsa
import zoo.cases.Kt017SigRsaPss
import zoo.cases.Kt018RsaOaepSha256
import zoo.cases.Kt019RsaOaep
import zoo.cases.Kt020RsaPkcs1Encrypt
import zoo.cases.Kt021RsaRaw
import zoo.cases.Kt022Sha384AsKdf
import zoo.cases.Kt023Sha1IntoMac
import zoo.cases.Kt024CacheKey
import zoo.cases.Kt025KeyLiteralLow
import zoo.cases.Kt026KeyLiteralHigh
import zoo.cases.Kt027KeyFromString
import zoo.cases.Kt028ZeroIvCbc
import zoo.cases.Kt029GcmConstIv
import zoo.cases.Kt030IvEqualsKey
import zoo.cases.Kt031GcmShortTag
import zoo.cases.Kt032Pbkdf2Sha1
import zoo.cases.Kt033PbeMd5Des
import zoo.cases.Kt034Sha1PrngSeed
import zoo.cases.Kt035SeededCtor
import zoo.cases.Kt036KeyStoreConstPw
import zoo.cases.Kt037KeystoreTemplate
import zoo.cases.Kt038KeystoreDefault
import zoo.cases.Kt039DeviceIdKey
import zoo.cases.Kt040OldTls
import zoo.cases.Kt041MissGetter
import zoo.cases.Kt042MissWrapperParam
import zoo.cases.Kt043MissEnum
import zoo.cases.Kt044MissInstanceField
import zoo.cases.Kt045TrustAll
import zoo.cases.Kt046DelegatingTrust
import zoo.cases.Kt047HostnameAll
import zoo.cases.Kt048ShadedBcProvider
import zoo.cases.Kt049TinkTypeUrl
import zoo.cases.Kt050NscReference
import zoo.cases.Kt051OkHttpPins
import zoo.cases.Kt052Material
import zoo.cases.Kt055SslTlsAliases
import zoo.cases.Kt056BlowfishDesede2Key

/** Every zoo-kotlin case of the base module, in case order (DESIGN A.11). An explicit list: no reflection, no keep rules. */
object CaseRegistry {
    val ALL: List<Case> = listOf(
        Kt001AesGcmConst(),
        Kt002AesCbcConst(),
        Kt003AesBare(),
        Kt004ChaChaPoly(),
        Kt005AesConcat(),
        Kt006AesStringBuilder(),
        Kt007AesStringConcat(),
        Kt008ConstValOther(),
        Kt009ObjectVal,
        Kt010CompanionVal(),
        Kt011StaticWrittenTwice(),
        Kt012RsaKpg1024(),
        Kt013EcKpgP256(),
        Kt014HmacKeyGen(),
        Kt015SigEcdsa(),
        Kt016SigSha1Rsa(),
        Kt017SigRsaPss(),
        Kt018RsaOaepSha256(),
        Kt019RsaOaep(),
        Kt020RsaPkcs1Encrypt(),
        Kt021RsaRaw(),
        Kt022Sha384AsKdf(),
        Kt023Sha1IntoMac(),
        Kt024CacheKey(),
        Kt025KeyLiteralLow(),
        Kt026KeyLiteralHigh(),
        Kt027KeyFromString(),
        Kt028ZeroIvCbc(),
        Kt029GcmConstIv(),
        Kt030IvEqualsKey(),
        Kt031GcmShortTag(),
        Kt032Pbkdf2Sha1(),
        Kt033PbeMd5Des(),
        Kt034Sha1PrngSeed(),
        Kt035SeededCtor(),
        Kt036KeyStoreConstPw(),
        Kt037KeystoreTemplate(),
        Kt038KeystoreDefault(),
        Kt039DeviceIdKey(),
        Kt040OldTls(),
        Kt041MissGetter(),
        Kt042MissWrapperParam(),
        Kt043MissEnum(),
        Kt044MissInstanceField(),
        Kt045TrustAll(),
        Kt046DelegatingTrust(),
        Kt047HostnameAll(),
        Kt048ShadedBcProvider(),
        Kt049TinkTypeUrl(),
        Kt050NscReference(),
        Kt051OkHttpPins(),
        Kt052Material(),
        Kt055SslTlsAliases(),
        Kt056BlowfishDesede2Key(),
    )
}
