package org.openchain.scab;

import com.google.gson.Gson;
import java.util.Map;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.text.StringSubstitutor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.yaml.snakeyaml.Yaml;

public class App {
    private static final Logger LOG = LoggerFactory.getLogger(App.class);

    public static void main(String[] args) {
        String template = args.length > 0 ? args[0] : "name: ${user.name}";
        String text = StringSubstitutor.createInterpolator().replace(template);
        Map<String, Object> doc = new Yaml().load(text);
        LOG.info("{}", StringUtils.abbreviate(new Gson().toJson(doc), 80));
    }
}
