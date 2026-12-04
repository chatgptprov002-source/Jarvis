package com.jarvis.ci;
import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
public final class Probe extends Instrumentation {
    static { System.loadLibrary("jarvis_probe"); }
    private static native String nativeProbe(String state);
    @Override public void onCreate(Bundle arguments){super.onCreate(arguments);start();}
    @Override public void onStart(){
        Bundle b=new Bundle();
        try {
            String result=nativeProbe(getTargetContext().getFilesDir().getAbsolutePath());
            b.putString("stream",result+"\n");
            finish(result.startsWith("JARVIS_SANDBOX_PASS")?Activity.RESULT_OK:Activity.RESULT_CANCELED,b);
        } catch(Throwable t){b.putString("stream","JARVIS_SANDBOX_FAIL "+t.getClass().getName()+"\n");finish(Activity.RESULT_CANCELED,b);}
    }
}
