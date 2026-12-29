package io.appthreat.javasrc2cpg.querying.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.javasrc2cpg.testfixtures.JavaDataflowFixture
import io.shiftleft.semanticcpg.language.*

class StaticReceiverTests extends JavaDataflowFixture:

  behavior of "Dataflow through the class name of a static call"

  override val code: String =
      """
      |import java.security.KeyPairGenerator;
      |import java.security.MessageDigest;
      |import com.acme.store.Registry;
      |
      |public class Foo {
      |  static class Kept extends Registry {}
      |  public static void twoKeys() throws Exception {
      |    KeyPairGenerator strong = KeyPairGenerator.getInstance("MALICIOUS");
      |    KeyPairGenerator other = KeyPairGenerator.getInstance("SAFE");
      |    System.out.println(other);
      |  }
      |  public static void qualified() throws Exception {
      |    KeyPairGenerator strong = java.security.KeyPairGenerator.getInstance("MALICIOUS");
      |    KeyPairGenerator other = java.security.KeyPairGenerator.getInstance("SAFE");
      |    System.out.println(other);
      |  }
      |  public static void ownResult() throws Exception {
      |    KeyPairGenerator strong = KeyPairGenerator.getInstance("MALICIOUS");
      |    System.out.println(strong);
      |  }
      |  public static void converted(int n) {
      |    String s = "MALICIOUS";
      |    String a = String.valueOf(s);
      |    String b = String.valueOf(n);
      |    System.out.println(b);
      |  }
      |  public static void property() {
      |    String s = "MALICIOUS";
      |    System.setProperty("cmd", s);
      |    System.out.println(System.getProperty("cmd"));
      |  }
      |  public static void propertyResult() {
      |    String s = "MALICIOUS";
      |    String before = System.setProperty("cmd", s);
      |    System.out.println(System.getProperty("cmd"));
      |  }
      |  public static void library() {
      |    String s = "MALICIOUS";
      |    boolean ok = Registry.put(s);
      |    System.out.println(Registry.current());
      |  }
      |  public static void projectClass() {
      |    String s = "MALICIOUS";
      |    boolean ok = Kept.save(s);
      |    System.out.println(Kept.find("name"));
      |  }
      |}
      |""".stripMargin

  private def reaches(method: String): Boolean =
    val (source, sink) = getConstSourceSink(method)
    sink.reachableBy(source).nonEmpty

  it should "not link two calls whose results are used" in {
      reaches("twoKeys") shouldBe false
      reaches("qualified") shouldBe false
      reaches("converted") shouldBe false
  }

  it should "keep the flow into the result of the call itself" in {
      reaches("ownResult") shouldBe true
  }

  it should "keep the flow through what the class holds" in {
      reaches("property") shouldBe true
      reaches("propertyResult") shouldBe true
      reaches("library") shouldBe true
      reaches("projectClass") shouldBe true
  }
end StaticReceiverTests
