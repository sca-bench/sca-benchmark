package com.example.scabench;

import android.os.Bundle;
import androidx.appcompat.app.AppCompatActivity;
import com.google.gson.Gson;
import okhttp3.OkHttpClient;

// 선언한 세 의존을 모두 실제로 참조한다. R8 축소가 미사용 코드를 잘라내는 fixture 특성상,
// 참조가 있어야 이 컴포넌트들이 최종 APK 에 남는다(정답=실제 빌드 결과).
public class MainActivity extends AppCompatActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        OkHttpClient client = new OkHttpClient();
        String json = new Gson().toJson(client.toString());
        setTitle(json);
    }
}
