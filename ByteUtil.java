package com.hynet.yfk.gateway.util.sm;

import java.io.*;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;

/**
 * <p>
 * Description: 字节操作类
 * </p>
 * <p>
 * Copyright: Copyright (c) 2012
 * </p>
 * <p>
 * Create Date: 2012-09-06
 * </p>
 * <p>
 * Company: HENGBAO
 * </p>
 * 
 * @author husy
 * @version $Id: ByteUtil.java,v 1.1 husy Exp $
 */
public final class ByteUtil {

	public static String byte2hex(byte b) {
		return "" + "0123456789abcdef".charAt(0xF & b >> 4) + "0123456789abcdef".charAt(b & 0xF);
	}

	public static String byteArry2Hex(byte[] bs) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < bs.length; i++) {
			sb.append(byte2hex(bs[i]));
		}
		return bs.toString();
	}

	/**
	 * 将字符串压缩成为BCD,并以字节数组形式返回
	 * 
	 * 只接受 0123456789ABCDEF
	 * 
	 * @param field
	 *            源字符串
	 * @return 压缩BCD后的字节数组
	 */
	public static byte[] strToBCDBytes(String field) {
		try {
			field = field.toUpperCase();
			// 判断传入字符串长度是否可压缩BCD,如长度为单数则右补0
			field = field.length() % 2 == 0 ? field : field + "0";
			// 获取字符串的字节数组
			byte[] bytes = field.getBytes("GBK");
			// 定义接收压缩BCD后的字节数组
			byte[] byts = new byte[field.length() / 2];
			// 两字节进行高低位或运算
			for (int i = 0; i < bytes.length / 2; i++) {
				// int j = i * 2;
				// 判断是数字0-9或字符串A-F
				byte tempHigh = bytes[i * 2] > 0x39 ? (byte) (bytes[i * 2] - 0x37) : (byte) (bytes[i * 2] - 0x30);
				byte tempLow = bytes[i * 2 + 1] > 0x40 ? (byte) (bytes[i * 2 + 1] - 0x37) : (byte) (bytes[i * 2 + 1] - 0x30);
				// 转换后的压缩字节
				byts[i] = (byte) (tempHigh << 4 | tempLow);
			}
			// 返回压缩后BCD字节数组
			return byts;
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	/**
	 * BCD字节数组解码转换为字符串 bcd->ascii->str
	 * 
	 * @param bytes
	 *            BCD字节数组
	 * @return 解压后的非压缩字符串表现形式
	 */
	public static String BCDBytesToStr(byte[] bytes) {
		try {
			int len = bytes.length;
			// 定义解压BCD后的新字节数组
			byte[] byts = new byte[len * 2];
			// 将压缩的BCD字节解压成两个非压缩字节
			for (int i = 0; i < len; i++) {
				// 判断是数字0-9还是字符串A-F 小于10的,加0x30,(0~9) 大于10的,加0x37,(A~Z)
				// (变小写加0x57) CHAR + 'A' - 10
				byts[i * 2] = ((bytes[i] >>> 4) & 0x0F) > 0x09 ? (byte) ((((bytes[i] >>> 4) & 0x0F) + 0x37) & 0xFF) // zimu
						: (byte) ((((bytes[i] >>> 4) & 0x0F) + 0x30) & 0xFF);
				byts[i * 2 + 1] = (bytes[i] & 0x0F) > 0x09 ? (byte) (((bytes[i] & 0x0F) + 0x37) & 0xFF) : (byte) (((bytes[i] & 0x0F) + 0x30) & 0xFF);
			}
			return new String(byts, "GBK");
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	/**
	 * 把字节数组转换成16进制字符串
	 * 
	 * @param bArray
	 * @return
	 */
	public static final String byteArrayToHexStr(byte[] bArray) {
		StringBuffer sb = new StringBuffer(bArray.length);
		String sTemp;
		for (int i = 0; i < bArray.length; i++) {
			sTemp = Integer.toHexString(0xFF & bArray[i]);
			if (sTemp.length() < 2)
				sb.append(0);
			sb.append(sTemp.toUpperCase());
		}
		return sb.toString();
	}

	/**
	 * 将字符串本地编码转换成16进制的字符串
	 * 
	 * @param field
	 *            源字符串
	 * @return 16进制字符串
	 */
	public static String strLocalToHexString(String field) {
		// 定义新的16进制字符串
		StringBuilder builder = new StringBuilder();
		// 循环获取对应的ASCII字符串
		for (int i = 0; i < field.length(); i++) {
			// int temp = field.charAt(i);
			// 拼接16进制字符串
			builder.append(Integer.toHexString(field.charAt(i)));
		}
		return builder.toString();
	}

	/**
	 * 将16进制字符串转换成本地编码字符串
	 * 
	 * @param field
	 *            16进制字符串
	 * @return 字符串
	 */
	public static String hexStringToStrLocal(String field) {
		try {
			// 获取16进制字符串的字节
			byte[] bytes = field.getBytes("GBK");
			// 获取新数组长度
			int len = bytes.length;
			// 定义新字节数组
			byte[] byts = new byte[len / 2];
			// 循环获取新字符串
			for (int i = 0; i < len / 2; i++) {
				// int j = i * 2;
				byts[i] = (byte) (((bytes[i * 2] << 4) | bytes[i * 2 + 1]) & 0XFF);
			}
			return new String(byts, "GBK");
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	public static int byteArrayToInt(byte[] b) {
		byte[] bs = new byte[4];
		if (b.length == 1) {
			System.arraycopy(b, 0, bs, 3, 1);
		} else if (b.length == 2) {
			System.arraycopy(b, 0, bs, 2, 2);
		} else {
			System.arraycopy(b, 0, bs, 0, 4);
		}

		return (bs[0] << 24) + ((bs[1] & 0xFF) << 16) + ((bs[2] & 0xFF) << 8) + (bs[3] & 0xFF);
	}

	/**
	 * 整型转byte数组
	 * 
	 * @param num
	 * @return byte[]
	 */
	public static byte[] int2bytes(int num) {
		byte[] b = new byte[4];
		for (int i = 0; i < 4; i++) {
			b[i] = (byte) (num >>> (24 - i * 8));
		}
		return b;
	}

	public static short byteArrayToShort(byte[] b) {
		ByteBuffer byteBuff = ByteBuffer.wrap(b);
		return byteBuff.getShort();
	}

	public static byte[] shortToBytes(short value) {
		byte[] bytes = new byte[2];
		ByteBuffer byteBuffer = ByteBuffer.wrap(bytes);
		byteBuffer.putShort(value);
		return bytes;
	}

	public static byte[] str2cbcdtemp(String s) {
		if (s.length() % 2 != 0) {
			s = "0" + s;
		}
		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		char[] cs = s.toCharArray();
		for (int i = 0; i < cs.length; i += 2) {
			baos.write((cs[i] - 48) << 4 | (cs[i + 1] - 48));
		}
		return baos.toByteArray();
	}

	public static String cbcd2stringtemp(byte[] b) {
		StringBuffer sb = new StringBuffer();
		for (int i = 0; i < b.length; i++) {
			int h = ((b[i] & 0xff) >> 4) + 48;
			sb.append((char) h);
			int l = (b[i] & 0x0f) + 48;
			sb.append((char) l);
		}
		return sb.toString();
	}

	/**
	 * 计算报文长度,两字节报文长度(高位在前)
	 * 
	 * @param len
	 * @return
	 */
	public static byte[] getByteMessageLen(int len) {
		byte[] buf = new byte[2];
		// 取高8位
		buf[0] = (byte) (len >> 8);
		// 取低8
		buf[1] = (byte) (len & 0xff);
		return buf;
	}

	/**
	 * @函数功能: 10进制串转为BCD码
	 * @输入参数: 10进制串
	 * @输出结果: BCD码
	 */
	public static byte[] str2Bcd(String asc) {
		int len = asc.length();
		int mod = len % 2;

		if (mod != 0) {
			asc = "0" + asc;
			len = asc.length();
		}

		byte abt[] = new byte[len];
		if (len >= 2) {
			len = len / 2;
		}

		byte bbt[] = new byte[len];
		abt = asc.getBytes();
		int j, k;

		for (int p = 0; p < asc.length() / 2; p++) {
			if ((abt[2 * p] >= '0') && (abt[2 * p] <= '9')) {
				j = abt[2 * p] - '0';
			} else if ((abt[2 * p] >= 'a') && (abt[2 * p] <= 'z')) {
				j = abt[2 * p] - 'a' + 0x0a;
			} else {
				j = abt[2 * p] - 'A' + 0x0a;
			}

			if ((abt[2 * p + 1] >= '0') && (abt[2 * p + 1] <= '9')) {
				k = abt[2 * p + 1] - '0';
			} else if ((abt[2 * p + 1] >= 'a') && (abt[2 * p + 1] <= 'z')) {
				k = abt[2 * p + 1] - 'a' + 0x0a;
			} else {
				k = abt[2 * p + 1] - 'A' + 0x0a;
			}

			int a = (j << 4) + k;
			byte b = (byte) a;
			bbt[p] = b;
		}
		return bbt;
	}

	public static String bcd2Str(byte[] bytes) {
		char temp[] = new char[bytes.length * 2], val;

		for (int i = 0; i < bytes.length; i++) {
			val = (char) (((bytes[i] & 0xf0) >> 4) & 0x0f);
			temp[i * 2] = (char) (val > 9 ? val + 'A' - 10 : val + '0');

			val = (char) (bytes[i] & 0x0f);
			temp[i * 2 + 1] = (char) (val > 9 ? val + 'A' - 10 : val + '0');
		}
		return new String(temp);
	}

	/**
	 * 把字节数组转换为对象
	 * 
	 * @param bytes
	 * @return
	 * @throws IOException
	 * @throws ClassNotFoundException
	 */
	public static final Object bytesToObject(byte[] bytes) throws IOException, ClassNotFoundException {
		ByteArrayInputStream in = new ByteArrayInputStream(bytes);
		ObjectInputStream oi = new ObjectInputStream(in);
		Object o = oi.readObject();
		oi.close();
		return o;
	}

	/**
	 * 把可序列化对象转换成字节数组
	 * 
	 * @param s
	 * @return
	 * @throws IOException
	 */
	public static final byte[] objectToBytes(Serializable s) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		ObjectOutputStream ot = new ObjectOutputStream(out);
		ot.writeObject(s);
		ot.flush();
		ot.close();
		return out.toByteArray();
	}

	/**
	 * MD5加密字符串，返回加密后的字节数组
	 * 
	 * @param origin
	 * @return
	 */
	public static byte[] MD5Encode(String origin) {
		return MD5Encode(origin.getBytes());
	}

	/**
	 * MD5加密字节数组，返回加密后的字节数组
	 * 
	 * @param bytes
	 * @return
	 */
	public static byte[] MD5Encode(byte[] bytes) {
		MessageDigest md = null;
		try {
			md = MessageDigest.getInstance("MD5");
			return md.digest(bytes);
		} catch (NoSuchAlgorithmException e) {
			e.printStackTrace();
			return new byte[0];
		}

	}

	public static byte bitToByte(String bitStr) {
		int re, len;
		if (null == bitStr) {
			return 0;
		}
		len = bitStr.length();
		if (len != 4 && len != 8) {
			return 0;
		}
		if (len == 8) {// 8 bit处理
			if (bitStr.charAt(0) == '0') {// 正数
				re = Integer.parseInt(bitStr, 2);
			} else {// 负数
				re = Integer.parseInt(bitStr, 2) - 256;
			}
		} else {// 4 bit处理
			re = Integer.parseInt(bitStr, 2);
		}
		return (byte) re;
	}

	public static byte hex2byte(String hex) {
		try {
			byte r = 0;
			char c = hex.charAt(0);
			byte l = (byte) ((c >= 'A') ? c - 'A' + 10 : c - '0');
			c = hex.charAt(1);
			r = (byte) ((c >= 'A') ? c - 'A' + 10 : c - '0');
			return (byte) ((l & 0xF) << 4 | r & 0xF);
		} catch (Exception e) {
			e.printStackTrace();
		}
		return 0;
	}

	public static byte[] hex2byteArray(String hex) {
		if (hex.length() % 2 != 0) {
			return null;
		}
		int len = hex.length() / 2;
		byte[] bs = new byte[len];
		for (int i = 0; i < len; i++) {
			String t = hex.substring(i * 2, (i + 1) * 2);
			if (!"".equals(t)) {
				bs[i] = hex2byte(t);
			}
		}
		return bs;
	}

	public static byte[] byteArrayRevers(byte[] bs) {
		byte[] nbs = new byte[bs.length];
		for (int i = 0; i < bs.length; i++) {
			nbs[i] = bs[bs.length - 1 - i];
		}
		return nbs;
	}

	public static String hexToAsc(String hex) {

		StringBuilder sb = new StringBuilder();

		for (int i = 0; i < hex.length() - 1; i += 2) {
			String outputString = hex.substring(i, i + 2);

			int decimal = Integer.parseInt(outputString, 16);

			sb.append((char) decimal);
		}
		return sb.toString();
	}

	public static String byteToHex(byte[] b) {
		StringBuffer sb = new StringBuffer();
		for (int i = 0; i < b.length; i++) {
			if (((int) b[i] & 0xff) < 0x10) {
				sb.append("0");
			}
			sb.append(Long.toString((int) b[i] & 0xff, 16));
		}
		return sb.toString();
	}

	public static String hex_asc_uEX(List<Byte> list, int length) {

		byte[] szTemp = new byte[length];

		for (int i = 0; i < length; i++) {

			szTemp[i] = list.get(i);

		}

		String hex = byteToHex(szTemp);
		return hex;
	}

	public static byte[] xOr(byte[] bs1, byte[] bs2) {
		byte[] bs = new byte[bs1.length];
		for (int i = 0; i < bs1.length; i++) {
			bs[i] = (byte) (bs1[i] ^ bs2[i]);
		}
		return bs;
	}
}
