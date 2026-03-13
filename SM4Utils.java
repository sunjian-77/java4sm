package com.hynet.yfk.gateway.util.sm;

import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;


public class SM4Utils {
	private String secretKey = "";
	private String iv = "";
	private boolean hexString = false;

	public SM4Utils(String secretKey, boolean hexString) {
		//只支持32长度的秘钥
		if (secretKey.length() > 32) {
			this.secretKey = secretKey.substring(0 , 32);
		} else {
			this.secretKey = secretKey;
		}
		this.hexString = hexString;
	}

	public String encryptDataECB1(String plainText) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_ENCRYPT;

			byte[] keyBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
			} else {
				keyBytes = secretKey.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_enc(ctx, keyBytes);
			byte[] encrypted = sm4.sm4_crypt_ecb(ctx, plainText.getBytes("GBK"));
			String cipherText = StringUtil.byteArray2hex(encrypted);
			return cipherText;
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}
	
	public String encryptDataECB1(byte[] bs) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_ENCRYPT;

			byte[] keyBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
			} else {
				keyBytes = secretKey.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_enc(ctx, keyBytes);
			byte[] encrypted = sm4.sm4_crypt_ecb(ctx, bs);
			String cipherText = StringUtil.byteArray2hex(encrypted);
			return cipherText;
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}
	
	public String encryptDataECB4UTF81(String plainText) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_ENCRYPT;

			byte[] keyBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
			} else {
				keyBytes = secretKey.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_enc(ctx, keyBytes);
			byte[] encrypted = sm4.sm4_crypt_ecb(ctx, plainText.getBytes());
			String cipherText = StringUtil.byteArray2hex(encrypted);
			return cipherText;
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}

	public String decryptDataECB1(String cipherText) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_DECRYPT;

			byte[] keyBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
			} else {
				keyBytes = secretKey.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_dec(ctx, keyBytes);
			byte[] decrypted = sm4.sm4_crypt_ecb(ctx, Base64.getDecoder().decode(cipherText));
			return new String(decrypted, "GBK");
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}
	
	public String decryptDataECB1(byte[] cipherBs) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_DECRYPT;

			byte[] keyBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
			} else {
				keyBytes = secretKey.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_dec(ctx, keyBytes);
			byte[] decrypted = sm4.sm4_crypt_ecb(ctx, cipherBs);
			return new String(decrypted, "GBK");
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}

	public String encryptDataCBC1(String plainText) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_ENCRYPT;

			byte[] keyBytes;
			byte[] ivBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
				ivBytes = Util.hexStringToBytes(iv);
			} else {
				keyBytes = secretKey.getBytes();
				ivBytes = iv.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_enc(ctx, keyBytes);
			byte[] encrypted = sm4.sm4_crypt_cbc(ctx, ivBytes, plainText.getBytes("GBK"));
			String cipherText = Base64.getEncoder().encodeToString(encrypted);
			if (cipherText != null && cipherText.trim().length() > 0) {
				Pattern p = Pattern.compile("\\s*|\t|\r|\n");
				Matcher m = p.matcher(cipherText);
				cipherText = m.replaceAll("");
			}
			return cipherText;
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}

	public String decryptDataCBC1(String cipherText) {
		try {
			SM4Context ctx = new SM4Context();
			ctx.isPadding = true;
			ctx.mode = SM4.SM4_DECRYPT;

			byte[] keyBytes;
			byte[] ivBytes;
			if (hexString) {
				keyBytes = Util.hexStringToBytes(secretKey);
				ivBytes = Util.hexStringToBytes(iv);
			} else {
				keyBytes = secretKey.getBytes();
				ivBytes = iv.getBytes();
			}

			SM4 sm4 = new SM4();
			sm4.sm4_setkey_dec(ctx, keyBytes);
			byte[] decrypted = sm4.sm4_crypt_cbc(ctx, ivBytes, Base64.getDecoder().decode(cipherText));
			return new String(decrypted, "GBK");
		} catch (Exception e) {
			e.printStackTrace();
			return null;
		}
	}

	public static String generateValidKey(String mainSeqId) {
		//String mainSeqId = "ABD17E7ED399EF68AB5660155D6E226D2C92EAC3254A4A66BED83AED0ADA1E9E";
		byte[] bs = StringUtil.hex2byteArray418(mainSeqId);
		byte[] bs1 = new byte[8];
		byte[] bs2 = new byte[8];
		byte[] bs3 = new byte[8];
		byte[] bs4 = new byte[8];
		System.arraycopy(bs, 0, bs1, 0, 8);
		System.arraycopy(bs, 8, bs2, 0, 8);
		System.arraycopy(bs, 16, bs3, 0, 8);
		System.arraycopy(bs, 24, bs4, 0, 8);
		byte[] fbs = ByteUtil.xOr(bs1, bs2);
		byte[] fbs1 = ByteUtil.xOr(fbs, bs3);
		byte[] fbs2 = ByteUtil.xOr(fbs1, bs4);
		byte[] fbs3 = new byte[8];
		byte temp;
		for (int i = 0 ; i < fbs2.length ; i ++) {
			 temp = fbs2[i];
			 fbs3[i] = (byte) (~temp);
		}
		String fsYz = StringUtil.byteArray2hex(fbs2).toUpperCase() + StringUtil.byteArray2hex(fbs3).toUpperCase();
		SM4Utils sm4 = new SM4Utils("0123456789ABCDEFFEDCBA9876543210", true);
		String secureKey = sm4.encryptDataECB1(ByteUtil.hex2byteArray(fsYz));
		return secureKey.toUpperCase();
	}
}
