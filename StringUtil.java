package com.hynet.yfk.gateway.util.sm;

import org.apache.commons.lang.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.charset.Charset;
import java.sql.Time;
import java.text.DecimalFormat;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

public class StringUtil {

	private static final int maxBuffer = 1024;

	/**
	 * 字符串补位到一定长度,如果原字符串大于指定长度,则截取原字符串后指定长度位数
	 * 
	 * @param orgStr
	 *            原字符串
	 * @param flag
	 *            true左补fillChar、false右补fillChar
	 * @param fillChar
	 *            补位字符
	 * @param length
	 *            期望长度
	 * @return
	 */
	public static String getFixLengthStr(String orgStr, boolean flag, String fillChar, int length) {

		if (StringUtils.isBlank(orgStr) || length <= 0) {
			return null;
		}

		StringBuffer strBuffer = new StringBuffer();
		int orgLength = orgStr.length();

		if (orgLength > length) {
			return orgStr.substring(orgLength - length);
		}

		if (flag) {

			for (int i = 0; i < length - orgLength; i++) {
				strBuffer.append(fillChar);
			}
			strBuffer.append(orgStr);

		} else {
			strBuffer.append(orgStr);
			for (int i = 0; i < length - orgLength; i++) {
				strBuffer.append(fillChar);
			}
		}

		return strBuffer.toString();
	}

	public static boolean isEmpty(String str) {
		if (null == str || "".equals(str.trim()) || "null".equals(str.trim())) {
			return true;
		} else {
			return false;
		}
	}

	public static boolean isEmpty(Object obj) {
		String str = obj2String(obj);
		if (null == str || "".equals(str.trim()) || "null".equals(str.trim())) {
			return true;
		} else {
			return false;
		}
	}

	public static boolean isEmptyStr(String str) {
		if (null == str) {
			return true;
		}
		return str.trim().isEmpty();
	}

	public static boolean isEmptyStr(String... str) {
		for (String s : str) {
			if ((s == null) || (s.trim().isEmpty()))
				return true;
		}
		return false;
	}

	public static boolean isNull(Object lst) {
		if (null == lst) {
			return true;
		}
		return false;
	}

	
	public static boolean isEmpty(List lst) {
		if (null == lst) {
			return true;
		}
		return lst.isEmpty();
	}

	/**
	 * 获取32位长度的UUID字符串
	 * 
	 * @return
	 */
	public static String getUuid() {
		String uuid = UUID.randomUUID().toString();
		return uuid.replaceAll("-", "");
	}

	public static String formatAmount(String numStr) {
		DecimalFormat df = new DecimalFormat("##,##0.00");
		return df.format(Double.valueOf(numStr));
	}

	public static String nullStr(String str) {
		if (null == str) {
			return "";
		}
		return str;
	}

	/**
	 * 十进制String转成十六进制String
	 * 
	 * @param b
	 * @return
	 */
	public static String byte2HexString(byte[] b) {

		String a = "";
		for (int i = 0; i < b.length; i++) {
			String hex = Integer.toHexString(b[i] & 0xFF);
			if (hex.length() == 1) {
				hex = '0' + hex;
			}

			a = a + hex;
		}

		return a;
	}

	// public static boolean isNull(String str) {
	// if (null == str || "".equals(str.trim()) || "null".equals(str.trim())) {
	// return true;
	// } else {
	// return false;
	// }
	// }

	/**
	 * 对十六进制字符串取反
	 * 
	 * @param hexStr
	 * @return
	 */
	public static String getInvHexStr(String hexStr) {
		byte[] oldbyte = HexBinary.decode(hexStr);
		byte[] newbyte = new byte[oldbyte.length];
		for (int i = 0; i < oldbyte.length; i++) {
			int intbyte = ~(oldbyte[i]);
			newbyte[i] = (byte) intbyte;
		}
		return HexBinary.encode(newbyte);
	}

	/**
	 * 对十六进制字符串前后依次异或
	 * 
	 * @param hexStr
	 * @return 1个长度的16进制串
	 */
	public static String devolutionXOR(String hexStr) {
		byte[] oldbyte = HexBinary.decode(hexStr);
		byte[] newbyte = new byte[1];
		byte tmpByte = 0;
		for (int i = 0; i < oldbyte.length; i++) {
			if (i == 0) {
				tmpByte = (byte) (oldbyte[i] ^ oldbyte[i + 1]);
			} else if (i + 2 == oldbyte.length) {
				tmpByte = (byte) (tmpByte ^ oldbyte[i + 1]);
				break;
			} else {
				tmpByte = (byte) (tmpByte ^ oldbyte[i + 1]);
			}
		}
		newbyte[0] = tmpByte;
		return HexBinary.encode(newbyte);
	}

	/**
	 * byte数组转换为int
	 * 
	 * @param src
	 * @param offset
	 * @return
	 */
	public static int bytesToInt(byte[] src, int offset) {
		int value = (int) (((src[offset] & 0xFF) << 24) | ((src[offset + 1] & 0xFF) << 16) | ((src[offset + 2] & 0xFF) << 8) | (src[offset + 3] & 0xFF));

		return Math.abs(value);
	}

	public static String stream2Str(InputStream in, String encoding, int bufferLen) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		String str = null;
		if (bufferLen == -1)
			bufferLen = maxBuffer;
		try {
			byte[] buffer = new byte[bufferLen];
			int bytesRead = -1;
			while ((bytesRead = in.read(buffer)) != -1) {
				out.write(buffer, 0, bytesRead);
			}
			byte[] obs = out.toByteArray();
			str = new String(obs, encoding);
			return str;
		} catch (Exception e) {
			e.printStackTrace();
		} finally {
			try {
				out.close();
			} catch (IOException ex) {
			}
		}
		return str;
	}

	public static String append(String oriStr, String appendStr, int length, boolean isHead) {
		StringBuilder sb = new StringBuilder();
		if (oriStr == null) {
			return null;
		}
		sb.append(oriStr);
		while (sb.length() < length) {
			if (isHead) {
				oriStr = appendStr + oriStr;
				sb.insert(0, appendStr);
			} else {
				sb.append(appendStr);
			}
		}
		return sb.toString();
	}

	public static String obj2String(Object obj) {
		if (obj == null) {
			return "";
		} else if (obj instanceof Time) {
			return String.valueOf((Time) obj);
		} else if (obj instanceof BigDecimal) {
			return ((BigDecimal) obj) + "";
		} else {
			return String.valueOf(obj);
		}
	}

	public static String obj2Str(Object obj) {
		if (obj == null) {
			return null;
		} else {
			return obj.toString();
		}
	}

	public static String encodeTran(String inputStr) {
		byte[] tmpArray = Base64.getDecoder().decode(inputStr);
		String outStr = new String(tmpArray);
		return outStr;
	}

	public static String camel2Line(String camelStr) {
		StringBuilder sb = new StringBuilder();
		String t = "";
		for (int i = 0; i < camelStr.length(); i++) {
			t = String.valueOf(camelStr.charAt(i));
			if (t.equals(t.toUpperCase())) {
				sb.append("_").append(t.toLowerCase());
			} else {
				sb.append(t);
			}
		}
		return sb.toString();
	}

	public static String byteArray2hex(byte[] bs) {
		StringBuffer sb = new StringBuffer();
		for (int i = 0; i < bs.length; i++) {
			sb.append(byte2hex(bs[i]));
		}
		return sb.toString();
	}

	public static String byte2hex(byte b) {
		return "" + "0123456789abcdef".charAt(0xF & b >> 4) + "0123456789abcdef".charAt(b & 0xF);
	}

	public static byte[] hex2byteArray418(String hex) {
		hex = hex.toUpperCase();
		if (hex.length() % 2 != 0) {
			return null;
		}
		int len = hex.length() / 2;
		byte[] bs = new byte[len];
		for (int i = 0; i < len; i++) {
			String t = hex.substring(i * 2, i * 2 + 2);
			bs[i] = hex2byte(t);
		}
		return bs;
	}

	public static byte hex2byte(String hex) {
		byte r = 0;
		char c = hex.charAt(0);
		byte l = (byte) ((c >= 'A') ? c - 'A' + 10 : c - '0');
		c = hex.charAt(1);
		r = (byte) ((c >= 'A') ? c - 'A' + 10 : c - '0');
		return (byte) ((l & 0xF) << 4 | r & 0xF);
	}

	/**
	 * 按照规范生成经过base64转码的二维码信息<br>
	 * ——STX(0x02): 起始符，标识二维码有效信息数据的开始1 Byte<br>
	 * ——Length: 有效数据长度，从编码类型（Code Type）到结束符（ETX）的字节数2 Bytes<br>
	 * ——Code Type: 二维码的编码类型2 Byte<br>
	 * ——0x01 QR码<br>
	 * ——0x02 GM码<br>
	 * ——Data Value: 二维码编码信息数据n Byte<br>
	 * ——ETX（0x03）: 结束符，标识二维码有效信息数据的结束1 Byte<br>
	 * ——LRC: 校验位，从STX到ETX所有字节的异或结果1 Byte<br>
	 * 
	 * @param dataV
	 *            二维码有效内容
	 * @return 经过base64转码的二维码信息
	 */
	public static String crQrCode(String dataV) {

		StringBuilder data = new StringBuilder();

		// 起始符
		String stx = "02";
		// 有效数据长度
		String l = "";
		// 二维码编码类型QR码
		String code_type = "0001";
		// 数据
		String dataValue = dataV;
		// 结束符
		String etx = "03";
		// 校验位(从STX到ETX所有字节的异或结果)
		String lrc = "";

		// 获取有效内容的数据长度(code_type+dtHex)
		int c = HexBinary.decode(code_type).length;
		// 有效内容转换为16进制串
		String dtHex = HexBinary.encode(dataValue.getBytes(Charset.forName("utf-8")));
		int d = HexBinary.decode(dtHex).length;
		int tmpL = c + d;
		l = StringUtil.getFixLengthStr(String.valueOf(tmpL), true, "0", 4);
		// 数据按顺序重组
		data.append(stx).append(l).append(code_type).append(dtHex).append(etx);

		// 对所有数据进行异或,计算出lrc
		lrc = StringUtil.devolutionXOR(data.toString());
		// 对所有内容包括lrc进行base64转码
		data.append(lrc);
		// String base64Result = Base64.encode(HexBinary.decode(data.toString()));
		String base64Result = Base64.getEncoder().encodeToString(HexBinary.decode(data.toString()));

		return base64Result;

	}

	/**
	 * 解析二维码获取二维码有效数据内容
	 * 
	 * @param base64qrCode
	 * @return
	 * @throws IOException
	 */
	public static String parseQrCode(String base64qrCode) {

		// byte[] codeBytes = Base64.decode(base64qrCode);
		byte[] codeBytes = Base64.getDecoder().decode(base64qrCode);
		int dataLength = codeBytes.length - 7;

		byte[] dataBytes = new byte[dataLength];

		System.arraycopy(codeBytes, 5, dataBytes, 0, dataLength);

		return new String(dataBytes);

	}

	/**
	 * 字节异或
	 * 
	 * @param Data1
	 * @param Data2
	 * @param Len
	 * @return
	 */
	public static byte[] BitXor(byte[] Data1, byte[] Data2, int Len) {
		int i;
		byte Dest[] = new byte[Len];
		for (i = 0; i < Len; i++) {
			Dest[i] = (byte) (Data1[i] ^ Data2[i]);
		}
		return Dest;
	}

	/**
	 * 把16进制字符串取反
	 * 
	 * @param data
	 * @return 返回取反后的16进制字符串
	 */
	public static String getData(String data) {

		byte[] bydata = toByteArray(data);
		byte[] notdata = new byte[bydata.length];
		int i = 0;
		for (i = 0; i < 8; i++) {
			notdata[i] = (byte) (~bydata[i]);
		}
		String strdata = byteToStr(notdata);
		return strdata;
	}

	public static byte[] toByteArray(String hexString) {
		hexString = hexString.toLowerCase();
		final byte[] byteArray = new byte[hexString.length() / 2];
		int k = 0;
		for (int i = 0; i < byteArray.length; i++) {// 因为是16进制，最多只会占用4位，转换成字节需要两个16进制的字符，高位在先
			byte high = (byte) (Character.digit(hexString.charAt(k), 16) & 0xff);
			byte low = (byte) (Character.digit(hexString.charAt(k + 1), 16) & 0xff);
			byteArray[i] = (byte) (high << 4 | low);
			k += 2;
		}
		return byteArray;
	}

	/**
	 * 将字节数组转换为十六进制字符串
	 * 
	 * @param byteArray
	 * @return
	 */
	public static String byteToStr(byte[] byteArray) {
		String strDigest = "";
		for (int i = 0; i < byteArray.length; i++) {
			strDigest += byteToHexStr(byteArray[i]);
		}
		return strDigest;
	}

	/**
	 * 将字节转换为十六进制字符串
	 * 
	 * @param mByte
	 * @return
	 */
	public static String byteToHexStr(byte mByte) {
		char[] Digit = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };
		char[] tempArr = new char[2];
		tempArr[0] = Digit[(mByte >>> 4) & 0X0F];
		tempArr[1] = Digit[mByte & 0X0F];

		String s = new String(tempArr);
		return s;
	}

	/**
	 * 数字格式化
	 * 
	 * @param num
	 * @return
	 */
	public static String numFormat(int num) {
		DecimalFormat df = new DecimalFormat("000");
		return df.format(num);
	}
}
