import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import org.parosproxy.paros.network.HttpMessage;

// Verify the compiled upstream fix using ZAP's own HTTP message classes.
public class CheckResponseLength {
    public static void main(String[] args) throws Exception {
        Class<?> type = Class.forName("org.zaproxy.addon.mcp.McpHttpMessageHandler");
        Constructor<?> constructor = type.getDeclaredConstructors()[0];
        constructor.setAccessible(true);
        Object handler = constructor.newInstance(null, null, null, null, "0.4.0-local-fix");
        Method method = type.getDeclaredMethod("setJsonResponse", HttpMessage.class, int.class, String.class);
        method.setAccessible(true);
        HttpMessage message = new HttpMessage();
        method.invoke(handler, message, 200, "{\"text\":\"café 測試\"}");
        int declared = message.getResponseHeader().getContentLength();
        int actual = message.getResponseBody().length();
        System.out.println("Declared bytes=" + declared + ", actual bytes=" + actual);
        if (declared != actual) throw new AssertionError("Non-ASCII response would be truncated");
        System.out.println("PASS: non-ASCII response length is correct");
    }
}
