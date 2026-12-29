package demo;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

public class TwoKeys {
  public static KeyPair[] sameMethod() throws Exception {
    KeyPairGenerator strong = KeyPairGenerator.getInstance("RSA");
    strong.initialize(2048);
    KeyPair a = strong.generateKeyPair();
    KeyPairGenerator other = KeyPairGenerator.getInstance("DSA");
    other.initialize(1024);
    KeyPair b = other.generateKeyPair();
    return new KeyPair[] {a, b};
  }

  public static KeyPair[] qualified() throws Exception {
    KeyPairGenerator strong = java.security.KeyPairGenerator.getInstance("RSA");
    KeyPair a = strong.generateKeyPair();
    KeyPairGenerator other = java.security.KeyPairGenerator.getInstance("DSA");
    KeyPair b = other.generateKeyPair();
    return new KeyPair[] {a, b};
  }

  public static byte[][] digests(byte[] a, byte[] b) throws Exception {
    byte[] one = MessageDigest.getInstance("MD5").digest(a);
    byte[] two = MessageDigest.getInstance("SHA-256").digest(b);
    return new byte[][] {one, two};
  }
}
