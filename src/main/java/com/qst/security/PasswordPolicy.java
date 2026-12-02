package com.qst.security;
import java.security.*;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
public final class PasswordPolicy {
    private static final SecureRandom RNG = new SecureRandom();
    public static final long AGE = 90L*24*60*60*1000, LOCK = 10L*60*1000;
    public static boolean valid(String p) {
        return p != null && p.length() >= 8 && p.length() <= 128 && p.matches("(?s).*[A-Z].*") && p.matches("(?s).*[a-z].*") && p.matches("(?s).*[0-9].*") && p.matches("(?s).*[\\p{P}\\p{S}].*") && !p.matches("(?s).*\\p{Cntrl}.*");
    }
    public static int failures(long until,int count){return until>0?0:count;}
    public static long lockUntil(int failures,long now,long seconds){return failures>=5?now+seconds*1000:0;}
    public static boolean locked(long until,long now){return until>now;}
    public static boolean expired(long changed,long now) { return changed<=0 || now-changed>=AGE; }
    public static String hash(String p) { byte[] salt=new byte[16]; RNG.nextBytes(salt); return "pbkdf2$600000$"+Base64.getEncoder().encodeToString(salt)+"$"+Base64.getEncoder().encodeToString(derive(p,salt,600000)); }
    private static byte[] derive(String p,byte[] salt,int iterations) {
        PBEKeySpec spec=new PBEKeySpec(p.toCharArray(),salt,iterations,256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        catch(GeneralSecurityException e){throw new IllegalStateException(e);} finally {spec.clearPassword();}
    }
    public static boolean verify(String p,String hash){
        if(p==null || p.length()>128 || hash==null) return false;
        try {String[] a=hash.split("\\$",-1); if(a.length!=4 || !a[0].equals("pbkdf2") || !a[1].equals("600000"))return false; return MessageDigest.isEqual(derive(p,Base64.getDecoder().decode(a[2]),600000),Base64.getDecoder().decode(a[3]));} catch(IllegalArgumentException e){return false;}
    }
    private PasswordPolicy(){}
}
